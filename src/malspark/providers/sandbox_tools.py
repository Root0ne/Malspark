"""The job's sandbox report, as tools instead of one wall of JSON.

The report is the neutral sandbox report's document
(``schemas.sandbox_document``), whichever sandbox and reader produced it; each
tool reads its parts by name (``place``), never by a sandbox's own key.

The dynamic analyst has always been handed the whole report as text, chunked
to fit and truncated where it did not. That is the wrong shape for a model
that wants three specific things: what ran, what it talked to, and what the
sandbox's own signatures said. These tools let it ask.

In-process on purpose — there is no server to open, no transport to bind and
nothing to time out, because the report is already in the container. That is
what ``ToolRef(kind="sandbox")`` resolves to: a tool set built from the report
the job already downloaded.

One of the tools, ``sandbox_items``, reads the report as the sections of
``analysis.sandbox_sections``: whole items, each with the id a claim cites it
by, filtered by section, process id, a substring of any text value, a
signature or a list of ids. It is the one tool of the set another analyst may
be given on its own (``BaseAnalyst._sandbox_items_tool``).

A report the container does not have yields the same tools, each answering
``{"error": "no sandbox report for this job"}``, and the mock sandbox's empty
stand-in yields tools answering the sentence that says no sandbox ran. The
agent then knows the channel is empty rather than silently seeing tools that
return nothing.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from malspark.analysis.appended_endings import APPENDED_ENDINGS_KEY, endings_of
from malspark.analysis.launch_facts import launch_facts
from malspark.analysis.launch_ordered import ASKED_BY_THE_LAUNCH
from malspark.analysis.sandbox_sections import ITEMS_TOOL
from malspark.analysis.sandbox_short_form import part_path
from malspark.core.logger import logger
from malspark.pipeline.sandbox_status import NOT_RUN, sandbox_status
from malspark.providers.call_arguments import pick_argument
from malspark.providers.command_kinds import FEW_VALUES, CommandKind, command_kinds
from malspark.providers.detonation import selected
from malspark.schemas.sandbox_document import (
    CALLS_NOT_COUNTED_KEY,
    CHANNELS_READ_IN_PART_KEY,
    MEMBER_FACT_KEY,
    MOVED_KEY,
    PROCESS_ID_KEYS,
    PROCESS_PARENT_KEYS,
    moved_rows,
    pid_of,
    place,
    signature_pids,
    stated_id,
)
from malspark.schemas.sandbox_report import (
    HOST_WITHOUT_FLOW_KEY,
    HOSTS_WITHOUT_FLOW_STATEMENT,
    IN_TREE_ACTED_ON,
    IN_TREE_ACTING,
    IN_TREE_AS_KEY,
    LINEAGE_KEY,
    LINEAGE_LAUNCHER,
    LINEAGE_LAUNCHER_UNSETTLED,
    LINEAGE_REASON_KEY,
    LINEAGE_SAMPLE,
    MEMORY_DUMP,
    MEMORY_REGIONS_KEY,
    PROCESS_TASK_KEY,
    SAMPLE_TREE_KEY,
    STAGED_KEY,
    STAGED_NOTE_KEY,
    WHOSE_ACT_KEY,
    WHOSE_ACT_NOT_STATED,
    ProcessTrees,
    copies_of_the_submitted,
    dropped_size,
    dropped_split,
    is_memory_region,
    network_rows_stating,
    process_lineage,
    reading_of_run,
    runs_a_copy,
    runs_the_submitted_file,
    sample_process_trees,
    side_of_processes,
    sides_by_lineage,
    staged_note,
    started_by_the_sandbox,
    tree_statements,
    written_during_the_run,
)
from malspark.schemas.signature_indicators import (
    CHARS_LEFT_OUT,
    DESCRIPTION,
    EVENT,
    PROCESS,
    TARGET,
    VALUES,
    VALUES_LEFT_OUT,
)
from malspark.utils.marked_cut import marked_cut

if TYPE_CHECKING:
    from langchain_core.tools import BaseTool

# Every list a tool answers with is the whole list unless the caller asks for
# a page: ``offset`` is where the page starts and ``limit`` how many rows it
# holds, 0 for all of them. A page that stops short says so — ``N of M rows``
# and the ``next_offset`` to ask for — and how much of an answer a model reads
# at once is the platform's tool-answer sizing to decide, which says what it
# cut. A fixed row count used to cut every view at 200 rows without a word to
# the projection that read it, and an address past row 200 never reached the
# report.


def _page(rows: Sequence[Any], offset: Any = 0, limit: Any = 0) -> tuple[list[Any], dict[str, Any]]:
    """One page of ``rows`` and what it says about itself when it is not all of them."""
    start = max(0, _count(offset))
    wanted = _count(limit)
    stop = start + wanted if wanted > 0 else len(rows)
    shown = list(rows[start:stop])
    if start == 0 and len(shown) == len(rows):
        return shown, {}
    meta: dict[str, Any] = {"shown": f"{len(shown)} of {len(rows)} rows, from offset {start}"}
    if stop < len(rows):
        meta["next_offset"] = stop
    return shown, meta


# Beside rows whose times are bare numbers: a number states no unit, and only a
# written date settles its own.
TIMES_UNIT_KEY = "times_unit"
TIMES_UNIT_NOT_STATED = "unit not stated by the sandbox: {names}"
_TIME_KEYS = ("first_seen", "last_seen", "started", "terminated", "at", "time", "timestamp")
_BARE_NUMBER = re.compile(r"[+-]?[0-9]+(?:\.[0-9]+)?")


def _times_unit(rows: Sequence[Any]) -> dict[str, Any]:
    """What an answer says of the times its ``rows`` state as bare numbers; ``{}`` for none."""
    bare: set[str] = set()
    for row in rows:
        for held in (row, row.get("extra")) if isinstance(row, dict) else ():
            if not isinstance(held, dict):
                continue
            for key in _TIME_KEYS:
                value = held.get(key)
                if isinstance(value, bool) or not isinstance(value, int | float | str):
                    continue
                if not isinstance(value, str) or _BARE_NUMBER.fullmatch(value.strip()):
                    bare.add(key)
    if not bare:
        return {}
    names = ", ".join(key for key in _TIME_KEYS if key in bare)
    return {TIMES_UNIT_KEY: TIMES_UNIT_NOT_STATED.format(names=names)}


def _count(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError, OverflowError):
        return 0


_NO_REPORT = {"error": "no sandbox report for this job", "tool": "sandbox"}


def _no_sandbox_ran(report: dict[str, Any]) -> bool:
    """Whether ``report`` is one no sandbox produced: the mock's stand-in."""
    return sandbox_status(report).status == NOT_RUN


def _no_report(report: dict[str, Any] | None) -> dict[str, Any]:
    """The answer every tool gives where no sandbox ran, saying which absence it is.

    The mock sandbox's stand-in has well-formed empty sections, and a tool
    that read them would answer "0 processes" about a detonation that never
    happened.
    """
    if report is None:
        return dict(_NO_REPORT)
    return {"error": sandbox_status(report).statement, "tool": "sandbox"}


def _report_of(container: Any) -> dict[str, Any] | None:
    """The job's sandbox report as the neutral report's document every reader reads.

    ``container.sandbox_report`` is set by ``app.arun`` alongside
    ``sample_format``, for the same reason: agents are built lazily, from nodes
    that do not all carry the graph state. A ``SandboxReport`` assigned there
    instead of its document is laid out (``schemas.sandbox_document``) so both
    forms read identically here.
    """
    report = getattr(container, "sandbox_report", None)
    if report is None:
        return None
    if isinstance(report, dict):
        return report
    try:
        from malspark.schemas.sandbox_document import sandbox_document

        return sandbox_document(report)
    except Exception as exc:  # noqa: BLE001 — an unreadable report is an empty one
        logger.warning("sandbox tools: could not lay out the report (%s).", type(exc).__name__)
        return None


def _list_at(report: dict[str, Any], name: str) -> list[Any] | None:
    """The part ``name`` of the report where it is a list, else ``None``."""
    value = place(report, name)
    return value if isinstance(value, list) else None


# What a view says of a part the report does not hold. An empty list says the
# sandbox watched and saw nothing; a part that is not there says nothing
# either way, and answering it as ``[]`` read as "no network activity".
_ABSENT_STATEMENT = (
    "The report does not hold this part, so whether there was any is not known. "
    "This is not the same as none."
)


def _absent(*parts: str) -> dict[str, Any]:
    """The answer for parts the report does not hold: named absent, with no empty list."""
    return {"absent": list(parts), "statement": _ABSENT_STATEMENT}


# Where the content of a part the report has no list of stands, by the rows of
# its other lists that state it: each such part, to each list and how many.
STANDS_IN_KEY = "stands_in"
_STANDS_IN_STATEMENT = (
    "The report has no list of its own for a part named in stands_in; that many rows of the "
    "lists named there state it."
)


# What a view says where some rows of its channel, or some processes' calls it
# is read out of, could not be read.
_ROWS_NOT_READ = (
    "{unread} of {total} `{channel}` rows of the report were not read, as they do not hold "
    "the fields the channel needs."
)
# The same of a mapping path cut at the report's size.
_ROWS_CUT = (
    "The mapping path of `{channel}` matches more than the report holds, so its matches repeat "
    "or nest: those after the first {total} were not read."
)
_CALLS_NOT_READ = (
    "The calls of {unread} of {total} processes were not read, as the report holds no list "
    "of them there: what those processes did is not known, and this is not the same as none."
)
_CALLS_LEFT_OUT = (
    "API calls of the report are left out of this answer, as they could not be read or placed "
    "under one process: what they did is not known, and this is not the same as none."
)


def _rows_not_read(report: dict[str, Any], *parts: str) -> dict[str, Any]:
    """What an answer adds where channels its ``parts`` are read from were read in part.

    How many rows of each were not read, and the parts themselves under
    ``read_in_part``; nothing where every one was read whole.
    """
    marked = report.get(CHANNELS_READ_IN_PART_KEY)
    in_part = marked if isinstance(marked, dict) else {}
    channels = {part: part.rsplit(".", 1)[-1] for part in parts}
    found = {part: name for part, name in channels.items() if name in in_part}
    if not found:
        return {}
    said = []
    for name in found.values():
        unread, total, *cut = in_part[name]
        if unread:
            said.append(_ROWS_NOT_READ.format(unread=unread, total=total, channel=name))
        if any(cut):
            said.append(_ROWS_CUT.format(total=total, channel=name))
    return {"rows_statement": " ".join(said), "read_in_part": list(found)}


# What a view says of rows the platform moved out of its part.
_MOVED_ROWS = (
    "Not counted here: {count} {rows} the platform moved to the channel `{channel}`, "
    "seen only in the processes of its own launcher."
)


def _moved(report: dict[str, Any], part: str) -> dict[str, Any]:
    """What an answer about ``part`` adds where the platform moved rows out of it, else ``{}``.

    How many rows and to which channel (``sandbox_document.moved_rows``):
    without it an emptied part reads as one the sandbox recorded nothing in.
    """
    moved = moved_rows(report, part)
    if not moved:
        return {}
    said = [
        _MOVED_ROWS.format(count=count, rows="row" if count == 1 else "rows", channel=channel)
        for channel, count in moved.items()
    ]
    return {MOVED_KEY: moved, "moved_statement": " ".join(said)}


def _calls_not_read(
    report: dict[str, Any], *own: str, normalised_by: Sequence[str] | None = None
) -> dict[str, Any]:
    """What a view read out of the calls adds where some of them were not read.

    The rows of its ``own`` parts and of the calls that were not read
    (:func:`_rows_not_read`), the calls the reader left out of the processes'
    own (:data:`CALLS_NOT_COUNTED_KEY`), and the processes whose ``calls`` is
    no list, where the views read the processes' own lists. Where calls are
    missing, the view's ``own`` parts are named under ``read_in_part`` unless
    the report holds one of them: what the calls would have added is missing.
    """
    out = _rows_not_read(report, *own, "calls")
    in_part = [part for part in out.pop("read_in_part", ()) if part != "calls"]
    said: list[str] = []
    if report.get(CALLS_NOT_COUNTED_KEY):
        said.append(_CALLS_LEFT_OUT)
    rows = [proc for proc in _list_at(report, "processes") or [] if isinstance(proc, dict)]
    unread = sum(_not_a_list(proc.get("calls")) for proc in rows)
    if unread and not _list_at(report, "calls"):
        said.append(_CALLS_NOT_READ.format(unread=unread, total=len(rows)))
    if said:
        out["calls_statement"] = " ".join(said)
        unavailable, fills = _unavailable(report), _fills(normalised_by)
        if not any(_held(report, part, unavailable, fills) for part in own):
            in_part = list(own)
    if in_part:
        out["read_in_part"] = in_part
    return out


def _unavailable(report: dict[str, Any]) -> frozenset[str]:
    """The report's own ``unavailable`` list, each name as the platform's section id.

    A reader lays every part out, as an empty list where its sandbox could not
    give it, and names those parts here; read alone, the empty list would say
    "none observed".
    """
    from malspark.schemas.sandbox_report import section_id

    named = place(report, "unavailable")
    return frozenset(section_id(n) for n in named) if isinstance(named, list) else frozenset()


def _fills(normalised_by: Sequence[str] | None) -> frozenset[str] | None:
    """The list fields the job's reader declares it fills, or ``None`` when it is not known.

    ``normalised_by`` is ``(provider, source_format[, read_from])``
    (``normalised_by_of``); the declaration is the reader's own
    (``schemas.sandbox_report.normaliser_reading``), the one the sandbox
    sections read too.
    """
    if not normalised_by or len(normalised_by) not in (2, 3):
        return None
    from malspark.schemas.sandbox_report import normaliser_reading

    provider, source_format, *rest = (str(part or "").strip() for part in normalised_by)
    reading = normaliser_reading(source_format, provider, rest[0] if rest else "")
    return reading.fills if reading is not None else None


def _guest_path_fields(normalised_by: Sequence[str] | None) -> tuple[str, ...]:
    """The dropped-file fields the job's reader declares hold a guest path (``Reading``)."""
    reading = _reading(normalised_by)
    return reading.guest_path_fields if reading is not None else ()


# A view's source under the reader's word for it, where the two differ
# (``schemas.sandbox_report.REPORT_LIST_FIELDS``); every other source is its own.
_FILL_NAMES: dict[str, str] = {"calls": "processes.calls"}


def _held(
    report: dict[str, Any],
    part: str,
    unavailable: frozenset[str],
    fills: frozenset[str] | None = None,
) -> bool:
    """Whether the report holds ``part``: present, filled by its reader, not named unavailable.

    A part the job's reader declares it never fills (``fills``) is laid out
    empty whatever the sandbox saw, and is not held. A part is named
    unavailable by its own name, by its last component (``dns`` for
    ``network.dns``, ``mutexes`` for ``summary.mutexes``), or, for a network
    kind, by ``network``. ``calls`` is held where the flat call list or any
    process's own call list is present (``api_calls`` names it).
    """
    from malspark.schemas.sandbox_report import section_id

    if fills is not None and _FILL_NAMES.get(part, part) not in fills:
        return False
    leaf = part.rsplit(".", 1)[-1]
    names = {section_id(part), section_id(leaf)}
    if part.startswith("network."):
        names.add("network")
    if names & unavailable:
        return False
    if part == "calls":
        if isinstance(place(report, "calls"), list):
            return True
        return any(
            isinstance(proc, dict) and isinstance(proc.get("calls"), list)
            for proc in _list_at(report, "processes") or []
        )
    return place(report, part) is not None


def _absent_of(
    report: dict[str, Any], *sources: str, normalised_by: Sequence[str] | None = None
) -> dict[str, Any] | None:
    """``_absent`` naming ``sources`` when the report holds none of them, else ``None``."""
    unavailable, fills = _unavailable(report), _fills(normalised_by)
    if any(_held(report, source, unavailable, fills) for source in sources):
        return None
    return _absent(*sources)


def sandbox_report_section(
    report: dict[str, Any] | None, section: str, offset: int = 0, limit: int = 0
) -> dict[str, Any]:
    """One top-level section of the report, bounded.

    The escape hatch for a section the other tools do not model — ``target``,
    ``cti``, ``extracted``, ``memory``, ``ids`` or any block a sandbox published
    with no place of its own, under its own name. The section names are listed
    in the answer when the requested one is absent, so a model that guessed
    wrong can correct itself in one turn instead of guessing again.

    A part inside a section is read by its place, the keys and list positions
    joined by dots (``behavior.processtree``, ``extracted.0.config``): the
    names the short form of the report gives (``analysis.sandbox_short_form``).
    ``#<n>`` is the ``n``-th key of a block, for a key no call can write. A page
    asked of a block is of its entries, one asked of a text of its characters.
    """
    if report is None or _no_sandbox_ran(report):
        return _no_report(report)
    key = str(section) if str(section) in report else str(section).strip()
    paged = _count(offset) > 0 or _count(limit) > 0
    if key not in report or (paged and isinstance(report[key], dict | str)):
        path = part_path(report, key)
        if path is not None:
            return _part_page(_place_said(path, key), _value_at(report, path), offset, limit)
        return {
            "error": f"no section {key!r} in the report",
            "sections": sorted(str(k) for k in report),
        }
    value = report[key]
    if value is None:
        return {"section": key, **_absent(key)}
    if isinstance(value, list):
        rows, meta = _page(value, offset, limit)
        return {
            "section": key,
            "rows": rows,
            "total": len(value),
            **meta,
            **_moved(report, key),
        }
    return {"section": key, "value": _without_host_paths(value)}


def _place_said(path: tuple[Any, ...], asked: str) -> str:
    """The place of a part by its names, also where it was asked for by position."""
    name = ".".join(str(step) for step in path)
    return name if len(name) <= _PLACE_SAID_CHARS else asked


# The longest place an answer repeats; a longer one is said as it was asked for.
_PLACE_SAID_CHARS = 1_000


def _value_at(report: dict[str, Any], path: tuple[Any, ...]) -> Any:
    """The part at ``path``; a host path is written as the job's tools take it back."""
    node: Any = report
    for step in path:
        node = _without_host_paths(node)[step]
    return node


def _part_page(name: str, part: Any, offset: Any, limit: Any) -> dict[str, Any]:
    """One page of a part: a list's rows, a block's entries or a text's characters."""
    if part is None:
        return {"section": name, **_absent(name)}
    if isinstance(part, list):
        rows, meta = _page(part, offset, limit)
        return {"section": name, "rows": rows, "total": len(part), **meta}
    if isinstance(part, dict):
        keys, meta = _page(list(part), offset, limit)
        held = _without_host_paths(part)
        return {
            "section": name,
            "value": {key: held[key] for key in keys},
            **({"total": len(part), **meta} if meta else {}),
        }
    if isinstance(part, str):
        start = max(0, _count(offset))
        stop = start + _count(limit) if _count(limit) > 0 else len(part)
        out: dict[str, Any] = {"section": name, "value": part[start:stop]}
        if start or stop < len(part):
            out["shown"] = f"characters {start} to {min(stop, len(part))} of {len(part)}"
        if stop < len(part):
            out["next_offset"] = stop
        return out
    return {"section": name, "value": part}


# Where the platform recorded the capture it fetched beside the report. A host
# path, written by the platform and not by the sandbox, and a section answer is
# read by a model: it is named the way the job's capture tools take it back.
_CAPTURE_KEY = "pcap_local_path"


def _without_host_paths(value: Any) -> Any:
    if not isinstance(value, dict) or not value.get(_CAPTURE_KEY):
        return value
    from malspark.tools.staging import job_relative

    return {**value, _CAPTURE_KEY: job_relative(str(value[_CAPTURE_KEY]))}


def sandbox_processes(
    report: dict[str, Any] | None,
    offset: int = 0,
    limit: int = 0,
    *,
    normalised_by: Sequence[str] | None = None,
    room: int | None = None,
) -> dict[str, Any]:
    """The process tree: pid, parent, name and command line, one row each.

    Without the API calls. The call list is where a behaviour report's bulk
    is, and a process tree is the thing an analyst reads first — they are two
    different questions and answering both at once makes the cheap one
    expensive.

    An answer that does not show every row says first what the whole list holds:
    the kinds of command line in the sample's tree (:func:`_command_kinds`). So
    that it can say which of them it shows, it ends its page itself where the
    rows pass ``room`` characters, the most the caller's copy holds whole.
    """
    if report is None or _no_sandbox_ran(report):
        return _no_report(report)
    processes = place(report, "processes")
    if not isinstance(processes, list) or _absent_of(
        report, "processes", normalised_by=normalised_by
    ):
        return _absent("processes")
    # Every process's row; the place the sandbox started the submitted file
    # from is read from the report's own processes (each row read the one way
    # the document reads a process row, never the rows printed here), over
    # the whole listing whichever page is asked for, and the row of the same
    # process marked. Whose each process is, the rows' statement says
    # (:func:`_tree_statements`), never a flag of the sandbox's own.
    stated = _tree_statements(report, processes, _reading(normalised_by))
    indicators = getattr(_reading(normalised_by), "signature_indicators", None)
    guest_fields = indicators.guest_pid if indicators is not None else ()
    built = [
        _process_row(proc, in_tree, guest_fields) if isinstance(proc, dict) else None
        for proc, in_tree in zip(processes, stated, strict=True)
    ]
    marked = started_positions(report, normalised_by)
    staged = {id(row) for position, row in enumerate(built) if position in marked}
    page, meta = _page(built, offset, limit)
    held: dict[str, Any] = {}
    fits = room is None or _size(page) + _VIEW_WORDS_CHARS <= room
    if meta or not fits:
        chars = COMMAND_KINDS_CHARS if room is None else min(COMMAND_KINDS_CHARS, room // 4)
        kinds = _tree_command_kinds(built)
        if kinds and room is not None:
            fitting = _rows_within(page, room - chars - _VIEW_WORDS_CHARS)
            if fitting < len(page):
                page, meta = _page(built, offset, fitting)
        if kinds:
            start = max(0, _count(offset))
            held = _command_kinds(kinds, built, range(start, start + len(page)), chars)
    rows: list[dict[str, Any]] = []
    for row in page:
        if row is None:
            continue
        # The process whose image is the submitted file as the sandbox
        # started it: its path is the sandbox's, never the sample's doing.
        if id(row) in staged:
            row[STAGED_KEY] = True
        rows.append(row)
    answer: dict[str, Any] = {
        **held,
        "processes": rows,
        "total": len(processes),
        **meta,
        **_times_unit(rows),
        **_rows_not_read(report, "processes"),
    }
    count = sum(STAGED_KEY in row for row in rows)
    if count:
        answer = {STAGED_NOTE_KEY: staged_note(count), **answer}
    return answer


# What a process page says before its rows of the whole list's command lines:
# at most this many characters of them, and at most a quarter of the answer.
COMMAND_KINDS_CHARS = 10_000
# A longer command line is cut in the list of kinds, and its row holds it whole.
COMMAND_EXAMPLE_CHARS = 1_000
# A value at a place where the lines of one kind differ is cut here.
COMMAND_VALUE_CHARS = 80
# The places shown at which the lines of one kind differ; the rest are counted.
_PLACES_SHOWN = 8
# The programs named among the kinds left out for room.
_PROGRAMS_LEFT_OUT = 12
# The room kept for the view's own words beside its rows: the counts, the
# notes and what a later detonation's answer says of itself.
_VIEW_WORDS_CHARS = 2_000

COMMAND_KINDS_KEY = "command_line_kinds"
COMMAND_KINDS_NOTE = (
    "every kind of command line in the whole process list{whose}, not in this page alone. Lines "
    "that differ only in a number, or in a name or path at a place where more than {few} "
    "different ones stand, are one kind, shown by its first line; different_lines counts them, "
    "and differs_in gives, for the first such places, how many different values the kind has "
    "there and the first of them, as far as they fit (they may be different commands); "
    "places_not_shown counts its other such places. "
    "rows: how many processes ran it; first_row: the offset of the first; rows_on_this_page: 0 "
    "where this answer shows none of them"
)
_KINDS_OF_THE_TREE = " of the sample's process tree"
_KINDS_NOT_ALL_PLACED = (
    " but the rows outside the sample's process tree (rows the report does not place are counted)"
)
COMMAND_KINDS_LEFT_OUT = (
    "not listed for want of room, the programs with the most rows first; offset and limit "
    "list every row"
)


def _tree_command_kinds(built: Sequence[dict[str, Any] | None]) -> list[CommandKind]:
    """The kinds of command line of the rows not stated outside the sample's process tree."""
    return command_kinds(
        (at, line)
        for at, row in enumerate(built)
        if row is not None
        and row.get(SAMPLE_TREE_KEY) is not False
        and isinstance(line := row["command_line"], str)
    )


def _rows_within(page: Sequence[Any], room: int) -> int:
    """How many of ``page``'s first rows stay within ``room`` characters, one at least."""
    for at, row in enumerate(page):
        room -= _size(row)
        if room < 0:
            return max(1, at)
    return len(page)


def _command_kinds(
    kinds: Sequence[CommandKind],
    built: Sequence[dict[str, Any] | None],
    page: range,
    room: int,
) -> dict[str, Any]:
    """What the process list holds, as its kinds of command line, within ``room`` characters.

    Where not every kind fits, those of the programs with the fewest rows are
    listed first: what ran once is what a page of repeats hides. The rest are
    counted, with their programs. What a kind's lines differ in takes the room
    the kinds leave (:func:`_say_what_differs`) and leaves no kind out.
    """
    ran: Counter[str] = Counter()
    for kind in kinds:
        ran[kind.program] += len(kind.rows)
    listed: list[tuple[CommandKind, dict[str, Any]]] = []
    left_out: list[CommandKind] = []
    for kind in sorted(kinds, key=lambda kind: (ran[kind.program], kind.rows[0])):
        item: dict[str, Any] = {
            "example": marked_cut(kind.example, COMMAND_EXAMPLE_CHARS),
            "rows": len(kind.rows),
            "different_lines": kind.lines,
            "first_row": kind.rows[0],
            "rows_on_this_page": sum(at in page for at in kind.rows),
        }
        cost = _size(item)
        if cost > room:
            left_out.append(kind)
            continue
        room -= cost
        listed.append((kind, item))
    _say_what_differs(listed, room)
    listed.sort(key=lambda one: one[0].rows[0])
    unplaced = any(row is not None and SAMPLE_TREE_KEY not in row for row in built)
    whose = _KINDS_NOT_ALL_PLACED if unplaced else _KINDS_OF_THE_TREE
    said: dict[str, Any] = {
        "note": COMMAND_KINDS_NOTE.format(whose=whose, few=FEW_VALUES),
        "kinds": [item for _kind, item in listed],
    }
    if left_out:
        programs: Counter[str] = Counter()
        for kind in left_out:
            programs[marked_cut(kind.program, 80)] += 1
        said["kinds_left_out"] = {
            "count": len(left_out),
            "note": COMMAND_KINDS_LEFT_OUT,
            # A program's name is the sample's text: a value here, never a key.
            "programs": [
                {"program": name, "kinds": count}
                for name, count in programs.most_common(_PROGRAMS_LEFT_OUT)
            ],
        }
        if len(programs) > _PROGRAMS_LEFT_OUT:
            said["kinds_left_out"]["programs_not_named"] = len(programs) - _PROGRAMS_LEFT_OUT
    return {COMMAND_KINDS_KEY: said}


def _say_what_differs(listed: Sequence[tuple[CommandKind, dict[str, Any]]], room: int) -> None:
    """Give each listed kind the places its lines differ in, within ``room`` characters.

    At most :data:`_PLACES_SHOWN` places of a kind, each with the number of its
    values and the first of them; the other places are counted. The first place
    of every kind comes before the second of any, and so do the values. A kind
    for which no room is left says ``different_lines`` alone.
    """
    told: list[tuple[CommandKind, dict[str, Any]]] = []
    for kind, item in listed:
        frame = {"differs_in": [], "places_not_shown": len(kind.differs_in)}
        if kind.differs_in and (cost := _size(frame)) <= room:
            room -= cost
            item.update(frame)
            told.append((kind, item))
    places: list[tuple[tuple[str, ...], list[str]]] = []
    for at in range(_PLACES_SHOWN):
        for kind, item in told:
            if at < len(kind.differs_in) and len(item["differs_in"]) == at:
                differing = kind.differs_in[at]
                held: list[str] = []
                place = {"different": differing.different, "first_values": held}
                cost = _size(place)
                if cost <= room:
                    room -= cost
                    item["differs_in"].append(place)
                    item["places_not_shown"] -= 1
                    places.append((differing.values, held))
    for at in range(FEW_VALUES):
        for values, held in places:
            if at < len(values) and len(held) == at:
                shown = marked_cut(values[at], COMMAND_VALUE_CHARS)
                cost = _size(shown)
                if cost <= room:
                    room -= cost
                    held.append(shown)
    for _kind, item in told:
        for key in ("differs_in", "places_not_shown"):
            if not item[key]:
                del item[key]


def started_positions(
    report: dict[str, Any] | None, normalised_by: Sequence[str] | None
) -> frozenset[int]:
    """The places in the report's process list of the rows the sandbox started the file from.

    The one reading every surface that renders the report's process rows
    asks (``sandbox_report.started_by_the_sandbox``): read from the report's
    own processes, each row read the one way the document reads a process
    row, over the whole listing, with the run's reader. Empty where the report
    lists no processes.
    """
    if not isinstance(report, dict):
        return frozenset()
    processes = place(report, "processes")
    if not isinstance(processes, list) or not processes:
        return frozenset()
    reading = _reading(normalised_by)
    lineage = process_lineage(processes)
    named = {
        id(node)
        for node in started_by_the_sandbox(
            lineage,
            *_submitted(report),
            written=lambda: written_during_the_run(report, reading),
            shipped=_the_system_ships,
        )
    }
    return frozenset(position for position, node in enumerate(lineage) if id(node) in named)


def _the_system_ships(path: str) -> bool:
    """Whether the system itself ships ``path``, asked of the platform's one catalogue.

    The catalogue's own reading (``reporting.stated_host_values.shipped_match``):
    a path with a folder is asked whole; a bare name, which cannot be told
    from a program of that name, is asked as the end of a shipped path.
    """
    from malspark.reporting.stated_host_values import ENDSWITH, WHOLE, shipped_match

    if "\\" in path or "/" in path:
        return bool(shipped_match("path", WHOLE, path))
    return bool(path) and bool(shipped_match("path", ENDSWITH, "\\" + path))


def _submitted(report: dict[str, Any]) -> tuple[str, str]:
    """The name and digest the report's target states the submitted file under.

    On the target block, or on its ``file`` block where the document keeps a
    sandbox's own arrangement (``target.file.*``), as the reader reads either.
    """
    target = place(report, "target")
    held: dict[str, Any] = target if isinstance(target, dict) else {}
    block = held.get("file")
    nested: dict[str, Any] = block if isinstance(block, dict) else {}
    name, sha256 = (str(held.get(key) or nested.get(key) or "") for key in ("name", "sha256"))
    return name, sha256


def _calls_of(proc: Mapping[str, Any]) -> list[Any]:
    """A process's own calls; none where the report holds something else in their place."""
    calls = proc.get("calls")
    return calls if isinstance(calls, list) else []


def _not_a_list(value: Any) -> bool:
    """Whether a field that holds a list holds something else: what it says is not known."""
    return value is not None and not isinstance(value, list)


def _guest_pid_at(proc: dict[str, Any], paths: Sequence[str]) -> str | None:
    """The guest's pid a process row states at the first of ``paths`` that holds one."""
    from malspark.schemas.signature_indicators import held_at

    return next((pid for path in paths if (pid := pid_of(held_at(proc, path)))), None)


def _process_row(
    proc: dict[str, Any], in_tree: bool | None, guest_fields: Sequence[str] = ()
) -> dict[str, Any]:
    """One process's row of the view; ``in_tree``: where the report places it, where it says.

    ``guest_fields``: where the reader declares a process row holds the
    guest's pid (``IndicatorFields.guest_pid``).
    """
    row = {
        "pid": stated_id(proc),
        "ppid": stated_id(proc, PROCESS_PARENT_KEYS) or None,
        "name": proc.get("process_name") or proc.get("name") or "",
        "command_line": proc.get("command_line") or proc.get("cmd") or "",
        "first_seen": proc.get("first_seen"),
        "call_count": len(_calls_of(proc)),
    }
    # The guest's own number for the process, where it is another than the
    # report's id: a row of the dropped-files list can name its process (a
    # file's writer, a memory region's own) by that number alone.
    guest = _guest_pid_at(proc, guest_fields)
    if guest and guest != pid_of(row["pid"]):
        row["guest_pid"] = guest
    if _not_a_list(proc.get("calls")):
        # No count: a zero would say the process made none.
        del row["call_count"]
        row["absent"] = ["calls"]
    # Where the run submitted a generated launcher, the lineage the launch
    # record gives (``sandbox_report.attribute_the_launcher``).
    lineage = _launch_lineage(proc)
    if lineage:
        row[LINEAGE_KEY] = lineage
    # The task the reader listed it in, where the report holds several whose
    # process ids are each the task's own.
    task = _task_of(proc)
    if task:
        row["task"] = task
    # Whether the process is in the sample's process tree, left out where the
    # report does not say.
    if in_tree is not None:
        row[SAMPLE_TREE_KEY] = in_tree
    return row


def _tree_statements(
    report: dict[str, Any], processes: list[Any], reading: Any
) -> list[bool | None]:
    """Whether each listed process is in the sample's process tree; ``None`` where not said.

    What the rows state (``SAMPLE_TREE_KEY``, on a row's ``extra``) where the
    report's reader or the launch record's reading stated it; the launch
    lineage alone in a document kept before the rows stated it. In any other
    report the same rule is read from the listing itself, each task on its
    own (``sandbox_report.tree_statements``), by the name and digest the
    target states, a process whose image is a dropped file with that digest
    included (``sandbox_report.copies_of_the_submitted``); where such copies
    alone are known, only they and what they started are placed. A generated
    launcher's run whose rows state no lineage says nothing: which process is
    the launcher's is not known.
    """
    rows = [proc if isinstance(proc, dict) else {} for proc in processes]
    extras = [row["extra"] if isinstance(row.get("extra"), dict) else {} for row in rows]
    held = [extra.get(SAMPLE_TREE_KEY) for extra in extras]
    launched = _launcher_attributed(report, processes)
    if launched and not any(_launch_lineage(row) for row in rows):
        return [None] * len(rows)
    if any(isinstance(one, bool) for one in held):
        return [one if isinstance(one, bool) else None for one in held]
    lineage = process_lineage(processes)
    if launched:
        return sides_by_lineage(lineage, [_launch_lineage(row) for row in rows])
    by_task: dict[str, list[int]] = {}
    name, sha256 = _submitted(report)
    dropped: dict[str, list[dict[str, Any]]] = {}
    for row in _list_at(report, "dropped_files") or [] if sha256 else ():
        if isinstance(row, dict):
            dropped.setdefault(str(row.get(PROCESS_TASK_KEY) or ""), []).append(row)
    for position, node in enumerate(lineage):
        if node:
            by_task.setdefault(node["task"], []).append(position)
    out: list[bool | None] = [None] * len(processes)
    for positions in by_task.values():
        nodes = [lineage[at] for at in positions]
        copies = copies_of_the_submitted(dropped.get(nodes[0]["task"], []), [sha256], reading)
        started = [runs_a_copy(node["image_path"] or node["name"], copies) for node in nodes]
        if any(started):
            # A row's own statement of its place stands before the listing's
            # reading, so every process that runs the file is given one.
            for node, copy in zip(nodes, started, strict=True):
                if copy or runs_the_submitted_file(
                    node["name"], node["command_line"], name, sha256
                ):
                    node[SAMPLE_TREE_KEY] = True
        placed = tree_statements(nodes, name, sha256)
        for at, in_tree in zip(positions, placed, strict=True):
            out[at] = in_tree
    return out


def _task_of(proc: dict[str, Any]) -> str:
    """The task a reader listed a process in (``PROCESS_TASK_KEY``), ``""`` where it says none."""
    extra = proc.get("extra")
    value = extra.get(PROCESS_TASK_KEY) if isinstance(extra, dict) else None
    return str(value) if value else ""


def _launcher_attributed(report: dict[str, Any], processes: list[Any]) -> bool:
    """Whether ``report`` is of a run a generated launcher started, as the platform marked it.

    Its launch mark names a launcher (``schemas.sandbox_document.LAUNCH_KEY``,
    a platform mark no sandbox's document keeps), or a process carries the
    launch lineage the platform gave it (``sandbox_report.attribute_the_launcher``).
    """
    from malspark.schemas.sandbox_document import LAUNCH_KEY, LAUNCHER_ATTRIBUTION_KEY

    if LAUNCHER_ATTRIBUTION_KEY in report:
        return True
    mark = report.get(LAUNCH_KEY)
    if isinstance(mark, dict) and isinstance(mark.get("launcher"), dict):
        return True
    return any(isinstance(proc, dict) and _launch_lineage(proc) for proc in processes)


def _launch_lineage(proc: dict[str, Any]) -> str:
    """The lineage a launch record gave a process (the launcher's, not established, or the
    sample's); ``""`` else."""
    extra = proc.get("extra")
    value = extra.get(LINEAGE_KEY) if isinstance(extra, dict) else None
    return (
        str(value)
        if value in (LINEAGE_LAUNCHER, LINEAGE_LAUNCHER_UNSETTLED, LINEAGE_SAMPLE)
        else ""
    )


def sandbox_network(
    report: dict[str, Any] | None,
    offset: int = 0,
    limit: int = 0,
    *,
    normalised_by: Sequence[str] | None = None,
) -> dict[str, Any]:
    """DNS lookups, hosts, HTTP requests, TCP/UDP endpoints and TLS, per kind.

    Every row of every kind. A page (``offset``/``limit``) is taken per kind, so
    a sample that made a thousand DNS lookups cannot push its two HTTP requests
    off the page, and a kind cut short says ``<kind>_total`` and
    ``<kind>_next_offset``. A kind the report has no list of is named absent
    only where no row of the lists it has states it
    (``sandbox_report.network_rows_stating``); else ``stands_in`` names the
    lists whose rows do, with how many of them.
    """
    if report is None or _no_sandbox_ran(report):
        return _no_report(report)
    unavailable, fills = _unavailable(report), _fills(normalised_by)
    if not isinstance(report.get("network"), dict) or "network" in unavailable:
        return _absent("network")
    out: dict[str, Any] = {}
    unlisted: list[str] = []
    held: dict[str, list[Any]] = {}
    for key in NETWORK_VIEW_KINDS:
        rows = _list_at(report, f"network.{key}")
        if rows is None or not _held(report, f"network.{key}", unavailable, fills):
            unlisted.append(key)
        else:
            held[key] = rows
            page, meta = _page(rows, offset, limit)
            out[key] = [_with_resolver_fact(row) for row in page]
            if meta:
                out[f"{key}_total"] = len(rows)
                if "next_offset" in meta:
                    out[f"{key}_next_offset"] = meta["next_offset"]
    stated = {key: network_rows_stating(key, held) for key in unlisted}
    absent = [f"network.{key}" for key, lists in stated.items() if not lists]
    if absent:
        out.update(_absent(*absent))
    elsewhere = {f"network.{key}": lists for key, lists in stated.items() if lists}
    if elsewhere:
        out.update({STANDS_IN_KEY: elsewhere, "stands_in_statement": _STANDS_IN_STATEMENT})
    if any(isinstance(h, dict) and h.get(HOST_WITHOUT_FLOW_KEY) for h in out.get("hosts") or []):
        out["hosts_statement"] = HOSTS_WITHOUT_FLOW_STATEMENT
    out.update(_times_unit([row for kind in NETWORK_VIEW_KINDS for row in out.get(kind) or []]))
    out.update(_rows_not_read(report, *(f"network.{kind}" for kind in NETWORK_VIEW_KINDS)))
    return out


# The kinds the network view lists, in its order; the sandbox sections number
# their network items in this same order (``analysis.sandbox_sections``).
NETWORK_VIEW_KINDS: tuple[str, ...] = (
    "dns",
    "hosts",
    "http",
    "tcp",
    "udp",
    "domains",
    "icmp",
    "tls",
)


def _with_resolver_fact(row: Any) -> Any:
    """A flow or host row, marked ``public_resolver`` when it names a public DNS resolver.

    A platform fact beside the sandbox's own: a sandbox's guest resolves
    through a public resolver whatever the sample does, so an analyst reading
    a row to one is told what the address is before it reads it as a contact.
    """
    if not isinstance(row, dict):
        return row
    from malspark.extractors.network_extractor import is_public_resolver

    address = row.get("dst") or row.get("ip") or row.get("address")
    if isinstance(address, str) and is_public_resolver(address):
        return {**row, "public_resolver": True}
    return row


def _signature_techniques(sig: Mapping[str, Any]) -> list[str]:
    """The ATT&CK ids a sandbox tags one signature with, read from any field it uses.

    The normalised report's ``ttp_tags`` and the raw shapes it is read from
    (``ttp``, ``ttps``, ``attck_id``, ``technique_ids``), each read as the ids
    it writes (``analysis.technique_ids.technique_ids_in``); never the
    signature's name.
    """
    from malspark.analysis.technique_ids import technique_ids_in

    found: dict[str, None] = {}
    for key in ("ttp_tags", "ttp", "ttps", "attck_id", "technique_ids"):
        value = sig.get(key)
        for item in value if isinstance(value, list) else [value]:
            if item:
                found.update(dict.fromkeys(technique_ids_in(item)))
    return list(found)


# The most pids one signature row of an answer lists, as the row's references
# are held to five: a signature seen in fifty processes is placed by its first
# ten, and ``pids_total`` counts them all. The report states the count the same
# way (``SandboxSignature.pids_total``).
SIGNATURE_PIDS_SHOWN = 10

# The keys of one indicator as an entry states it (``SignatureIndicators._stated``
# writes them): the neutral form's, the task it was read in and how many times
# that task states it; the signature view lists each under the signature that
# names it. Nothing else in an answer is written with these keys alone.
INDICATOR_SIGNATURE = "signature"
INDICATOR_TASK = "task"
INDICATOR_TIMES = "times"
INDICATOR_KEYS: tuple[str, ...] = (
    INDICATOR_SIGNATURE,
    INDICATOR_TASK,
    PROCESS,
    TARGET,
    EVENT,
    DESCRIPTION,
    VALUES,
    VALUES_LEFT_OUT,
    CHARS_LEFT_OUT,
    INDICATOR_TIMES,
)

# What an item states of a process only indicators it does not list name.
_REST_PROCESS_KEYS = ("id", "image", SAMPLE_TREE_KEY, "not_listed", "not_settled")

# What an answer says of a signature beside its indicators: which images acted in how many
# of them, and where it leaves some out, the kinds of row the report states.
ACTED_BY_KEY = "acted_by"
INDICATOR_KINDS_KEY = "kinds"
# How many kinds (who acted, on whom) are told of one signature, how many different acts of
# one kind and values of one act, how many images acted, and how much of an act or a value.
KINDS_SHOWN = 8
KIND_ACTS_SHOWN = 4
ACTED_BY_SHOWN = 6
KIND_TEXT_CHARS = 160
# Of a kind whose rows pair two processes, where the process list gives the one acted on as
# a child of the one that acted, by their ids: who started it, and nothing of what the act was.
KIND_STARTED = "in {all_of_them} the process acted on is a child the acting one had started"

# Said once, under this key, by an answer that lists an indicator holding what
# was acted on and no word of what was done with it
# (``IndicatorFields.act_in_description``). It is on no row and takes none of
# the rows' room: it stands in what is kept back for the notice of a shortened
# answer (:func:`_answer_room`), which an answer shown whole does not carry.
INDICATORS_STATEMENT_KEY = "indicators_statement"
INDICATORS_STATEMENT = (
    "an indicator with {fields} and no description does not say whether it was written or opened"
)

# Where an indicator's process is listed more than once: no row is chosen.
INDICATOR_PROCESS_IN_TASKS = "listed in {count} tasks; the indicator names none of them"
INDICATOR_PROCESS_TWICE = "the task lists {count} processes under this id"

# How an answer that leaves indicators out says the rest are read: this view
# called again, by a signature's name from an offset, or by a process or a text.
INDICATORS_READ = (
    "this view with signature=<name> and offset=<offset>, process=<the report's process "
    "id> or contains=<text> lists them, {page} per call"
)
# What the paged call answers for an argument it cannot read, or a report
# whose format states no indicators.
INDICATORS_BAD_PROCESS = "process is not a process id in digits"
INDICATORS_NONE_DECLARED = "the report's format states no indicators for its signatures"
# Why a call naming a process lists no indicator: no indicator names that
# report's process id, or the number is the guest's pid of a listed process,
# whose report's process id is the one to ask with.
INDICATORS_NO_PROCESS = "no indicator names the report's process id {asked}"
INDICATORS_GUEST_PID = (
    "{asked} is the guest's pid of the process the report lists as process id {ids}; "
    "ask with process={first}"
)


def _reading(normalised_by: Sequence[str] | None) -> Any:
    """What the job's reader declares its reports hold (``Reading``), or ``None`` when unknown."""
    return reading_of_run(normalised_by)


def _size(value: Any) -> int:
    """What ``value`` adds to an answer written as the guardrail writes it, with its separator."""
    from malspark.core.safe_json import dumps

    return len(dumps(value, default=str)) + 2


def _held_text(value: Any, needle: str) -> bool:
    """Whether a string anywhere in ``value`` contains ``needle``, case not counted; one walk."""
    stack = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if needle in current.lower():
                return True
        elif isinstance(current, Mapping):
            stack.extend(current.values())
        elif isinstance(current, list | tuple):
            stack.extend(current)
    return False


# A field an indicator states that may hold a process, by its own name.
_PROCESS_FIELD = re.compile(r"proc|pid|image", re.IGNORECASE)


class SignatureIndicators:
    """Each signature's indicators as its ledger entry states them, the report read once.

    Read where the job's reader declares its source states them
    (``Reading.signature_indicators``), never by a format's own field name:
    the rows of a signature's name own, then, where the source lists its
    signatures again per task, those of every task row of the same name, each
    in its task. Every process an indicator names is resolved to the process
    row of the same report and task, with the facts the process view states
    for it (its image, the guest's pid where the reader declares where a row
    holds it, its launch lineage, whether it is in the sample's process tree);
    an id the task does not list is stated as not listed, and one listed more
    than once is stated as such, never dropped. Equal indicators of one task
    are listed once with their count (``times``). A name's indicators are in
    one order: those
    naming a process pairing (the acting and the target process) first, then
    those naming one process, then the rest, each group in the report's
    order. Every text is the report's and is written out
    (``sample_written_out``). Linear in the report: each name's indicators
    are gathered and resolved once, however many rows and calls read them.
    """

    def __init__(self, report: dict[str, Any] | None, normalised_by: Sequence[str] | None) -> None:
        reading = _reading(normalised_by)
        self.fields = getattr(reading, "signature_indicators", None)
        from malspark.schemas.process_identity import ProcessIdentities, ProcessKey

        # Every listed process by its task and the report's id, the guest's
        # pid an alias (``schemas.process_identity``), and the rows of each.
        self._identities = ProcessIdentities()
        self._rows: dict[ProcessKey, list[dict[str, Any]]] = {}
        self._own: dict[str, list[list[Any]]] = {}
        self._task_rows: dict[str, list[tuple[str, list[Any]]]] = {}
        self._names: list[str] = []
        self._task_only: list[str] = []
        self._resolved: dict[str, tuple[list[dict[str, Any]], list[int]]] = {}
        # What the report states of each process row's place, by the row.
        self._in_tree: dict[int, bool | None] = {}
        # What each signature's name states of its processes, read once.
        self._named_in_tree: dict[str, bool | None] = {}
        self._named_in_tree_as: dict[str, str | None] = {}
        if self.fields is None or not isinstance(report, dict):
            self.fields = None
            return
        from malspark.schemas.sandbox_document import PROCESS_ID_KEYS, channel_rows
        from malspark.schemas.signature_indicators import indicators_of

        processes = _list_at(report, "processes") or []
        listed = [proc for proc in processes if isinstance(proc, dict)]
        keys = self._identities.add_listing(
            (
                next((p for key in PROCESS_ID_KEYS if (p := pid_of(proc.get(key)))), ""),
                _task_of(proc),
                self._guest_pid(proc),
            )
            for proc in listed
        )
        for key, proc in zip(keys, listed, strict=True):
            if key is not None:
                self._rows.setdefault(key, []).append(proc)
        self._listing = {key.task for key in self._rows}
        self._in_tree = {
            id(proc): in_tree
            for proc, in_tree in zip(
                processes, _tree_statements(report, processes, reading), strict=True
            )
        }
        fields = self.fields
        named: dict[str, None] = {}
        signatures = place(report, "signatures")
        for row in signatures if isinstance(signatures, list) else []:
            if not isinstance(row, dict):
                continue
            name = _signature_name(row)
            named[name] = None
            listed = indicators_of(row, fields.lists)
            if listed:
                self._own.setdefault(name, []).append(listed)
        channels = place(report, "channels")
        held = channels.get(fields.task_channel) if isinstance(channels, dict) else None
        if fields.task_channel and held is not None:
            from malspark.schemas.sandbox_report import TASK_KEY

            for row in channel_rows(held) or []:
                if not isinstance(row, dict):
                    continue
                listed = indicators_of(row, fields.task_lists)
                if listed:
                    name = str(row.get(fields.task_name) or "")
                    task = str(row.get(TASK_KEY) or "")
                    self._task_rows.setdefault(name, []).append((task, listed))
        # The names in the report's order: a task row of a name no signature
        # row has is the report's too, listed after them.
        self._task_only = [name for name in self._task_rows if name not in named]
        named.update(dict.fromkeys(self._task_rows))
        self._names = list(named)

    def _process(self, procid: str, task: str) -> dict[str, Any]:
        """The process ``procid`` names in ``task`` (any task where none is stated), as listed."""
        from malspark.schemas.process_identity import ProcessKey

        out: dict[str, Any] = {"id": procid}
        # The report's own id, never a guest's pid: an indicator names its
        # processes by the process list's ids.
        held = self._identities.keys(procid, task or None, alias=False)
        if not task:
            tasks = {key.task for key in held}
            if len(tasks) > 1:
                out["not_settled"] = INDICATOR_PROCESS_IN_TASKS.format(count=len(tasks))
                return out
            task = next(iter(tasks), "")
        listed = self._rows.get(ProcessKey(task, procid)) or []
        if not listed:
            # Said only where the task lists processes at all.
            if (task in self._listing) if task else bool(self._rows):
                out["not_listed"] = True
            return out
        if len(listed) > 1:
            out["not_settled"] = INDICATOR_PROCESS_TWICE.format(count=len(listed))
            return out
        from malspark.schemas.sandbox_document import (
            PROCESS_IMAGE_PATH_KEYS,
            PROCESS_NAME_KEYS,
        )
        from malspark.schemas.signature_indicators import INDICATOR_TEXT_CHARS
        from malspark.utils.written_forms import sample_written_out

        (proc,) = listed
        # The guest's pid, where the reader declares where a process row holds
        # it: ``id`` is the report's own id for the process.
        guest = self._guest_pid(proc)
        if guest:
            out["guest_pid"] = guest
        name = next(
            (
                str(proc[key])
                for key in (*PROCESS_NAME_KEYS, *PROCESS_IMAGE_PATH_KEYS)
                if isinstance(proc.get(key), str) and proc[key].strip()
            ),
            "",
        )
        image = re.split(r"[\\/]", name.strip().strip('"'))[-1]
        if image:
            cut = image[:INDICATOR_TEXT_CHARS] + ("…" if len(image) > INDICATOR_TEXT_CHARS else "")
            out["image"] = sample_written_out(cut)
        lineage = _launch_lineage(proc)
        if lineage:
            out[LINEAGE_KEY] = lineage
        in_tree = self._in_tree.get(id(proc))
        if in_tree is not None:
            out[SAMPLE_TREE_KEY] = in_tree
        return out

    def _guest_pid(self, proc: dict[str, Any]) -> str | None:
        """The guest's pid a process row states, where the reader declares where; else ``None``."""
        return _guest_pid_at(proc, self.fields.guest_pid if self.fields is not None else ())

    def process_ids_of_guest(self, pid: str) -> list[str]:
        """The report's process ids of the processes whose guest's pid is ``pid``."""
        return self._identities.aliased(pid)

    def _stated(self, task: str, indicator: dict[str, Any], times: int) -> dict[str, Any]:
        """One indicator as the entry states it (:data:`INDICATOR_KEYS`): its processes resolved."""
        from malspark.utils.written_forms import sample_written_out

        out: dict[str, Any] = {}
        if task:
            out[INDICATOR_TASK] = sample_written_out(task)
        for key in (PROCESS, TARGET):
            if indicator.get(key):
                out[key] = self._process(indicator[key], task)
        for key in (EVENT, DESCRIPTION):
            if indicator.get(key):
                out[key] = sample_written_out(indicator[key])
        values = indicator.get(VALUES)
        if isinstance(values, dict) and values:
            # A field the reader declares states a process's guest pid is
            # printed with the process it resolved to where it is that
            # process's; any other number stays as stated.
            fields = self.fields
            printed = {
                name: str(out[key].get("guest_pid") or "")
                for key, names in (
                    (PROCESS, fields.process_guest_pid if fields is not None else ()),
                    (TARGET, fields.target_guest_pid if fields is not None else ()),
                )
                if isinstance(out.get(key), dict)
                for name in names
            }
            kept = {
                k: sample_written_out(v)
                for k, v in values.items()
                if not (printed.get(k) and pid_of(v) == printed[k])
            }
            if kept:
                out[VALUES] = {sample_written_out(k): v for k, v in kept.items()}
        if indicator.get(VALUES_LEFT_OUT):
            out[VALUES_LEFT_OUT] = indicator[VALUES_LEFT_OUT]
        cut = indicator.get(CHARS_LEFT_OUT)
        if isinstance(cut, dict) and cut:
            out[CHARS_LEFT_OUT] = {sample_written_out(k): n for k, n in cut.items()}
        if times > 1:
            out[INDICATOR_TIMES] = times
        return out

    def statement(self, listed: Iterable[Any]) -> dict[str, str]:
        """What an answer that lists the indicators ``listed`` says once of them, or ``{}``.

        That what was done with a value is not told
        (:data:`INDICATORS_STATEMENT`), where one of them holds a field of
        which the reader declares the description alone tells it, and states
        neither a description nor an event.
        """
        names = self.fields.act_in_description if self.fields is not None else ()
        open_values = [
            one[VALUES]
            for one in (listed if names else ())
            if isinstance(one.get(VALUES), dict) and not (one.get(EVENT) or one.get(DESCRIPTION))
        ]
        held = [f"`{name}`" for name in names if any(name in values for values in open_values)]
        if not held:
            return {}
        return {INDICATORS_STATEMENT_KEY: INDICATORS_STATEMENT.format(fields=" or ".join(held))}

    def resolved(self, name: str) -> tuple[list[dict[str, Any]], list[int]]:
        """``name``'s indicators as the entry states them, in their order, and each one's ``times``.

        Each distinct indicator of a task once, the first time the report
        states it; then in the one order (:func:`indicator_rank`). Read once
        per name.
        """
        held = self._resolved.get(name)
        if held is not None:
            return held
        from malspark.schemas.signature_indicators import (
            held_neutral,
            indicator_key,
            indicator_rank,
            neutral_indicator,
        )

        fields = self.fields
        if fields is None:
            return [], []
        distinct: dict[str, list[Any]] = {}
        sources = [
            *(("", listed) for listed in self._own.get(name, ())),
            *self._task_rows.get(name, ()),
        ]
        for task, listed in sources:
            for raw in listed:
                indicator = held_neutral(raw) if fields.neutral else neutral_indicator(raw, fields)
                key = indicator_key(indicator, task)
                found = distinct.get(key)
                if found is not None:
                    found[2] += 1
                else:
                    distinct[key] = [task, indicator, 1]
        ordered = sorted(distinct.values(), key=lambda held: indicator_rank(held[1]))
        stated = [self._stated(task, indicator, times) for task, indicator, times in ordered]
        held = (stated, [times for _task, _indicator, times in ordered])
        self._resolved[name] = held
        return held

    def stated(self, name: str) -> int:
        """How many indicators the report states for ``name``, each repeat counted."""
        return sum(self.resolved(name)[1])

    @property
    def names(self) -> list[str]:
        """Every signature name the report states indicators under, in the report's order."""
        return self._names

    @property
    def task_only(self) -> list[str]:
        """The names only a task report's signatures state, which no signature row has."""
        # A task row is held only where it lists indicators, so each states some.
        return list(self._task_only)

    def process_ids(self, name: str) -> set[str]:
        """The report's ids of the processes ``name``'s indicators name, acting or acted on."""
        from malspark.schemas.signature_indicators import PROCESS, TARGET

        return {
            str(one[key]["id"])
            for one in self.resolved(name)[0]
            for key in (PROCESS, TARGET)
            if isinstance(one.get(key), dict)
        }

    def may_name_a_process(self, name: str) -> bool:
        """Whether an indicator of ``name`` names a process, by an id or in a field that by its
        name may hold one, or states more fields than are kept."""
        return bool(self.process_ids(name)) or any(
            one.get(VALUES_LEFT_OUT) or any(map(_PROCESS_FIELD.search, one.get(VALUES) or ()))
            for one in self.resolved(name)[0]
        )

    def in_tree(self, name: str) -> bool | None:
        """Whether a process ``name``'s indicators name is in the sample's process tree.

        ``True`` where one of them, acting or acted on, is; ``False`` where
        every one is listed outside it; ``None`` where they name none, or
        where the report does not settle one of them and none is in the tree.
        Read once per name.
        """
        if name in self._named_in_tree:
            return self._named_in_tree[name]
        from malspark.schemas.signature_indicators import PROCESS, TARGET

        places = {
            one[key].get(SAMPLE_TREE_KEY)
            for one in self.resolved(name)[0]
            for key in (PROCESS, TARGET)
            if isinstance(one.get(key), dict)
        }
        said = True if True in places else False if places == {False} else None
        self._named_in_tree[name] = said
        return said

    def in_tree_as(self, name: str) -> str | None:
        """Whether a process of the sample's tree acts in ``name``'s indicators, or is acted on.

        :data:`IN_TREE_ACTING` where one acts; :data:`IN_TREE_ACTED_ON` where one is only
        acted on and every acting process is listed outside the tree. ``None``
        where none is in the tree, or where the report does not settle, or an
        indicator with a target does not name, who acted. Read once per name.
        """
        if name in self._named_in_tree_as:
            return self._named_in_tree_as[name]
        acting = {
            one[PROCESS].get(SAMPLE_TREE_KEY) if isinstance(one.get(PROCESS), dict) else None
            for one in self.resolved(name)[0]
            if one.get(PROCESS) or one.get(TARGET)
        }
        said = None
        if self.in_tree(name) is True:
            said = (
                IN_TREE_ACTING
                if True in acting
                else IN_TREE_ACTED_ON
                if acting == {False}
                else None
            )
        self._named_in_tree_as[name] = said
        return said

    def acted_by(self, name: str) -> str:
        """Which images acted in ``name``'s indicators, each with its rows; ``""`` for none named.

        ``wmic.exe ×8``; the side of the sample's process tree stands after the images of each
        side, unless all are in the tree. Rows that name no acting process are counted last. An
        image is one however its letters are cased, in the spelling met first.
        """
        sides: dict[Any, Counter[str]] = {}
        spelt: dict[str, str] = {}
        unnamed = 0
        for one, times in zip(*self.resolved(name), strict=True):
            process = one.get(PROCESS)
            if isinstance(process, dict):
                side = process.get(SAMPLE_TREE_KEY)
                image = _image_said(process)
                image = spelt.setdefault(image.lower(), image)
                sides.setdefault(side, Counter())[image] += times
            else:
                unnamed += times
        if not sides:
            return ""
        parts = []
        for side in sorted(sides, key=lambda one: (one is not True, one is not False)):
            ranked = sides[side].most_common()
            said = [f"{image} ×{count}" for image, count in ranked[:ACTED_BY_SHOWN]]
            if rest := ranked[ACTED_BY_SHOWN:]:
                said.append(f"{len(rest)} more images ×{sum(count for _image, count in rest)}")
            said_side = len(sides) > 1 or side is not True
            parts.append(", ".join(said) + (f" {_side_said(side)}" if said_side else ""))
        if unnamed:
            parts.append(f"no process named ×{unnamed}")
        return "; ".join(parts)

    def kinds(self, name: str) -> list[str]:
        """The kinds of row ``name``'s indicators are, each with its count, over the whole report.

        A kind is who acted and on whom, by image and side of the sample's process tree; it
        holds the different acts of its rows (the event, the description without the pids of
        the row's own processes), each with the values it was done on, the most frequent first
        (:func:`_acts_said`). At most :data:`KINDS_SHOWN` kinds; the rest are counted. Where a
        pair's second process is a child the first one started, by the ids of the process
        list, the kind says so (:data:`KIND_STARTED`).
        """
        rows: Counter[str] = Counter()
        acts: dict[str, dict[str, Counter[str]]] = {}
        started: Counter[str] = Counter()
        spelt: dict[str, str] = {}
        for one, times in zip(*self.resolved(name), strict=True):
            who = _pair_said(one.get(PROCESS), one.get(TARGET))
            who = spelt.setdefault(who.lower(), who)
            rows[who] += times
            values = one.get(VALUES)
            held = ", ".join(f"{k}={v}" for k, v in (values or {}).items())
            acts.setdefault(who, {}).setdefault(_act_said(one), Counter())[held] += times
            started[who] += times if self._started_by_the_actor(one) else 0
        ranked = rows.most_common()
        said = []
        for who, count in ranked[:KINDS_SHOWN]:
            done = _acts_said(acts[who])
            text = f"{who} ×{count}" + (f": {done}" if done else "")
            if started[who]:
                whole = "each row" if started[who] == count else f"{started[who]} of these rows"
                text += f" ({KIND_STARTED.format(all_of_them=whole)})"
            said.append(text)
        if rest := ranked[KINDS_SHOWN:]:
            said.append(f"{len(rest)} more kinds ×{sum(count for _who, count in rest)}")
        return said

    def _started_by_the_actor(self, one: Mapping[str, Any]) -> bool:
        """Whether the process list gives an indicator's target as a child of its process."""
        from malspark.schemas.process_identity import ProcessKey

        acting, target = one.get(PROCESS), one.get(TARGET)
        if not isinstance(acting, dict) or not isinstance(target, dict):
            return False
        if acting.get("not_settled") or target.get("not_settled"):
            return False
        task = str(one.get(INDICATOR_TASK) or "")
        listed = self._rows.get(ProcessKey(task, str(target.get("id")))) or []
        return len(listed) == 1 and pid_of(stated_id(listed[0], PROCESS_PARENT_KEYS)) == str(
            acting.get("id")
        )

    def holds_text(self, name: str, needle: str) -> bool:
        """Whether one of ``name``'s indicators, as the entry states it, holds ``needle``."""
        return bool(needle) and any(_held_text(one, needle) for one in self.resolved(name)[0])

    def of_item(self, signature: Any) -> dict[str, Any]:
        """What the item reader's signature item gains: its first indicators and where the rest are.

        At most ``SIGNATURE_INDICATORS_SHOWN`` in the one order; the rest are
        counted, with the call and the offset that list them
        (``indicators_left_out``, ``indicators_read``), the kinds of all its
        rows are told there (:meth:`kinds`), and the processes the rest
        name are named there (:meth:`_named_by_the_rest`). The item says on
        which side of the sample's process tree its processes are and which
        images acted, as the view does (:meth:`in_tree`, :meth:`acted_by`). ``{}`` where
        none is stated.
        """
        if self.fields is None or not isinstance(signature, dict):
            return {}
        from malspark.schemas.signature_indicators import (
            SIGNATURE_INDICATORS_PAGE,
            SIGNATURE_INDICATORS_SHOWN,
        )

        name = _signature_name(signature)
        stated, times = self.resolved(name)
        if not stated:
            return {}
        shown = stated[:SIGNATURE_INDICATORS_SHOWN]
        out: dict[str, Any] = {"indicators_stated": sum(times), "indicators": shown}
        in_tree = self.in_tree(name)
        if in_tree is not None:
            out[SAMPLE_TREE_KEY] = in_tree
        if acted := self.acted_by(name):
            out[ACTED_BY_KEY] = acted
        left = sum(times) - sum(times[: len(shown)])
        if left:
            out["indicators_left_out"] = {
                "signature": _written_name(name),
                "left_out": left,
                "offset": len(shown),
                INDICATOR_KINDS_KEY: self.kinds(name),
                **self._named_by_the_rest(shown, stated[len(shown) :]),
            }
            out["indicators_read"] = INDICATORS_READ.format(page=SIGNATURE_INDICATORS_PAGE)
        return out

    def _named_by_the_rest(
        self, shown: list[dict[str, Any]], rest: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """The processes only the indicators an item does not list name, acting or acted on.

        ``processes`` holds each once, in the one order, by its task, its id,
        its image and its side, at most :data:`SIGNATURE_PIDS_SHOWN` of them
        with how many there are past that (``processes_total``);
        ``naming_no_process`` counts the indicators among them that name none.
        """

        def _of(one: Mapping[str, Any]) -> Iterable[tuple[tuple[str, str], Mapping[str, Any]]]:
            task = str(one.get(INDICATOR_TASK) or "")
            for key in (PROCESS, TARGET):
                if isinstance(one.get(key), dict):
                    yield (task, str(one[key].get("id"))), one[key]

        held = {key for one in shown for key, _process in _of(one)}
        named: dict[tuple[str, str], dict[str, Any]] = {}
        none = 0
        for one in rest:
            named_here = list(_of(one))
            none += not named_here
            for key, process in named_here:
                if key not in held and key not in named:
                    task = {INDICATOR_TASK: key[0]} if key[0] else {}
                    said = {k: process[k] for k in _REST_PROCESS_KEYS if k in process}
                    named[key] = {**task, **said}
        out: dict[str, Any] = {"processes": list(named.values())[:SIGNATURE_PIDS_SHOWN]}
        if len(named) > SIGNATURE_PIDS_SHOWN:
            out["processes_total"] = len(named)
        if none:
            out["naming_no_process"] = none
        return out


def _side_said(side: Any) -> str:
    """Where a process stands to the sample's process tree, in words."""
    if not isinstance(side, bool):
        return "not placed by the report"
    return f"{'in' if side else 'outside'} the sample's process tree"


def _image_said(process: Mapping[str, Any]) -> str:
    """A resolved process by its image, or that the report's list does not settle one."""
    if process.get("not_settled"):
        return "a process id the report lists more than once"
    return str(process.get("image") or "a process the report's list does not name")


def _pair_said(acting: Any, target: Any) -> str:
    """``reg.exe (in the sample's process tree)``, or ``a.exe -> b.exe (both in …)``."""
    named = [one for one in (acting, target) if isinstance(one, dict)]
    if not named:
        return "no process named"
    images = [_image_said(one) for one in named]
    if not isinstance(acting, dict):
        images[0] = f"no acting process named -> {images[0]}"
    sides = [_side_said(one.get(SAMPLE_TREE_KEY)) for one in named]
    if len(named) > 1 and sides[0] != sides[1]:
        return " -> ".join(f"{i} ({side})" for i, side in zip(images, sides, strict=True))
    both = "both " if len(named) > 1 else ""
    return f"{' -> '.join(images)} ({both}{sides[0]})"


def _act_said(one: Mapping[str, Any]) -> str:
    """What an indicator states was done, without the ids of its own processes.

    Where an id stands more than once, the one before a word counts something (``4 bytes``)
    and is kept, unless it is named a process's id.
    """
    words = str(one.get(DESCRIPTION) or "")
    ids = {
        str(one[key][field])
        for key in (PROCESS, TARGET)
        if isinstance(one.get(key), dict)
        for field in ("id", "guest_pid")
        if one[key].get(field)
    }
    number = r"(?<![\w.])\d+(?![\w.])"
    stands = Counter(re.findall(number, words))

    def less_its_id(found: re.Match[str]) -> str:
        counts = stands[found[0]] > 1 and re.match(r"\s+\w", words[found.end() : found.end() + 9])
        named = re.search(
            r"(?i)\b(?:pid|process) $", words[max(0, found.start() - 9) : found.start()]
        )
        return found[0] if found[0] not in ids or (counts and not named) else "…"

    words = re.sub(number, less_its_id, words)
    return ", ".join(part for part in (str(one.get(EVENT) or ""), words) if part)


def _acts_said(acts: Mapping[str, Counter[str]]) -> str:
    """The acts of one kind with their values, each with its rows; ``""`` where none is stated.

    An act's values are listed where they are few; of many the number is said with the first
    of them. At most :data:`KIND_ACTS_SHOWN` acts, and as many values of one.
    """
    if not any(act or any(values) for act, values in acts.items()):
        return ""
    ranked = sorted(acts.items(), key=lambda item: -sum(item[1].values()))
    said = []
    for act, values in ranked[:KIND_ACTS_SHOWN]:
        rows = sum(values.values())
        text = (_cut_text(act) or "no act stated") + (f" ×{rows}" if len(ranked) > 1 else "")
        few = len(values) <= KIND_ACTS_SHOWN
        shown = [
            _cut_text(value or "no value stated")
            + (f" ×{count}" if few and len(values) > 1 else "")
            for value, count in (values.most_common() if few else list(values.items())[:1])
        ]
        if not few:
            text += f", {len(values)} different values, the first {shown[0]}"
        elif any(values):
            text += f", {', '.join(shown)}"
        said.append(text)
    if rest := ranked[KIND_ACTS_SHOWN:]:
        rows = sum(sum(values.values()) for _act, values in rest)
        said.append(f"{len(rest)} more acts ×{rows}")
    return "; ".join(said)


def _cut_text(text: str) -> str:
    return text if len(text) <= KIND_TEXT_CHARS else text[:KIND_TEXT_CHARS] + "…"


def _signature_name(row: Mapping[str, Any]) -> str:
    """A signature row's name, as the view's row states it."""
    return str(row.get("name") or row.get("signature") or "")


def _written_name(name: str) -> str:
    """A signature's name as an indicator's entry states it: the report's text, written out."""
    from malspark.utils.written_forms import sample_written_out

    return sample_written_out(name)


def _with_indicators(
    answer: dict[str, Any], names: list[str], indicators: SignatureIndicators, room: int
) -> dict[str, Any]:
    """The rows' answer, then in the room the rows leave: the counts, the indicators, the rest.

    Nothing is added unless every row fits within ``room`` characters with
    the counts beside them: then the answer is the one without indicators.
    Otherwise ``indicators_stated`` maps each signature that states
    indicators to their count, and ``indicators`` lists them, each with its
    signature's name, in one order across the signatures — every process
    pairing first, then those naming one process, then the rest, each group
    by signature and then in the signature's own order — while the whole
    answer stays within ``room``. Every signature is given its first
    indicator before any is given its second, in that order; one whose first
    does not fit lists none, and the others are still tried. Before them
    ``acted_by`` says which images acted in how many of each signature's
    (:meth:`SignatureIndicators.acted_by`), where it takes no more than a
    quarter of the room the rows leave. The room left is
    filled in the same order, stopping at the first that does not fit: what a
    signature has listed is the head of its own order.
    ``indicators_left_out`` counts, per signature, the indicators past that
    head, with the offset the paged call (``indicators_read``) lists them
    from and the kinds of all the signature's rows (:meth:`SignatureIndicators.kinds`),
    where they take no more than half the room the rows leave; where none is
    listed, each signature's count is what is left out.
    What is said once of those listed (:meth:`SignatureIndicators.statement`)
    is beside ``room``, so no indicator is left out for it.
    Linear in the page's indicators.
    """
    from malspark.schemas.signature_indicators import SIGNATURE_INDICATORS_PAGE, indicator_rank

    extras: dict[str, Any] = {
        "indicators_stated": {_written_name(name): indicators.stated(name) for name in names},
        "indicators_read": INDICATORS_READ.format(page=SIGNATURE_INDICATORS_PAGE),
    }
    if _size({**answer, **extras}) > room:
        return answer
    answer.update(extras)

    def _item(name: str, at: int) -> dict[str, Any]:
        return {INDICATOR_SIGNATURE: _written_name(name), **indicators.resolved(name)[0][at]}

    # Every signature's left-out count at its largest, so the counts are
    # known to fit before any indicator is placed; the kinds of their rows too,
    # where not every indicator fits.
    counts = sum(
        _size(
            {
                "signature": _written_name(name),
                "left_out": indicators.stated(name),
                "offset": len(indicators.resolved(name)[0]),
            }
        )
        for name in names
    )
    left = room - _size(answer) - counts - _size({"indicators": [], "indicators_left_out": []})
    acted = {_written_name(n): said for n in names if (said := indicators.acted_by(n))}
    if acted and _size({ACTED_BY_KEY: acted}) <= left // 4:
        answer[ACTED_BY_KEY] = acted
        left -= _size({ACTED_BY_KEY: acted})
    kinds: dict[str, list[str]] = {}
    every = (_size(_item(n, at)) for n in names for at in range(len(indicators.resolved(n)[0])))
    if sum(every) > left:
        kinds = {n: indicators.kinds(n) for n in names if indicators.stated(n) > 1}
        told = sum(_size({INDICATOR_KINDS_KEY: said}) for said in kinds.values())
        if told > left // 2:
            kinds = {}
        else:
            left -= told
    head = dict.fromkeys(names, 0)

    def _rank(name: str, at: int) -> int:
        return indicator_rank(indicators.resolved(name)[0][at])

    # One of each signature first, so none that states many keeps another out.
    for name in sorted((n for n in names if indicators.resolved(n)[0]), key=lambda n: _rank(n, 0)):
        cost = _size(_item(name, 0))
        if cost <= left:
            head[name] = 1
            left -= cost
    listed: list[dict[str, Any]] = []
    # Set at the first indicator that does not fit: none after it is listed.
    full = False
    for rank in range(3):
        for name in names:
            first = head[name] > 0
            if first and _rank(name, 0) == rank:
                listed.append(_item(name, 0))
            at = max(head[name], 1)
            while first and at < len(indicators.resolved(name)[0]) and _rank(name, at) == rank:
                item = _item(name, at)
                cost = _size(item)
                if full or cost > left:
                    full = True
                    break
                listed.append(item)
                left -= cost
                at += 1
            head[name] = at if first else 0
    if not listed and not kinds:
        return answer
    # The platform's own keys of the answer, after its rows.
    answer.update(indicators.statement(listed), indicators=listed)
    rest = []
    for name in names:
        times = indicators.resolved(name)[1]
        past = sum(times[head[name] :])
        if past:
            row = {"signature": _written_name(name), "left_out": past, "offset": head[name]}
            rest.append({**row, INDICATOR_KINDS_KEY: kinds[name]} if name in kinds else row)
    if rest:
        answer["indicators_left_out"] = rest
    else:
        del answer["indicators_read"]
    return answer


def _indicator_page(
    indicators: SignatureIndicators,
    signature: Any,
    process: Any,
    contains: Any,
    offset: Any,
    room: int,
) -> dict[str, Any]:
    """The indicators a signature's name, a process id and a text keep, one page from ``offset``.

    In the report's order of signatures and each one's own order, every
    indicator the report states, each with its signature's name; a page is
    at most ``SIGNATURE_INDICATORS_PAGE`` of them and stays within ``room``
    characters (one at least), ``next_offset`` naming where the next starts;
    what is said once of them (:meth:`SignatureIndicators.statement`) is
    beside ``room``. Linear in the report's indicators.
    """
    from malspark.schemas.signature_indicators import PROCESS, SIGNATURE_INDICATORS_PAGE, TARGET

    if indicators.fields is None:
        return {"indicators": [], "matched": 0, "no": INDICATORS_NONE_DECLARED}
    wanted = None
    if process not in (None, ""):
        # ``pid_of`` reads digits written with spaces around them.
        wanted = pid_of(process) or None
        if wanted is None:
            return {"error": INDICATORS_BAD_PROCESS}
    asked = str(signature or "").strip().casefold()
    needle = str(contains or "").lower()
    matched: list[dict[str, Any]] = []
    for name in indicators.names:
        written = _written_name(name)
        if asked and asked not in (name.strip().casefold(), written.strip().casefold()):
            continue
        for one in indicators.resolved(name)[0]:
            if wanted is not None and wanted not in {
                str(one[key].get("id"))
                for key in (PROCESS, TARGET)
                if isinstance(one.get(key), dict)
            }:
                continue
            item = {INDICATOR_SIGNATURE: written, **one}
            if needle and not _held_text(item, needle):
                continue
            matched.append(item)
    start = max(0, _count(offset))
    page: list[dict[str, Any]] = []
    answer: dict[str, Any] = {"indicators": page, "matched": len(matched), "offset": start}
    left = room - _size({**answer, "next_offset": len(matched)})
    for item in matched[start : start + SIGNATURE_INDICATORS_PAGE]:
        cost = _size(item)
        if page and cost > left:
            break
        page.append(item)
        left -= cost
    stop = start + len(page)
    if stop < len(matched):
        answer["next_offset"] = stop
    answer.update(indicators.statement(page))
    if wanted is not None and not matched:
        # An empty answer says why: no indicator names that process id, or
        # the number is a guest's pid, with the process id to ask with.
        ids = indicators.process_ids_of_guest(wanted)
        answer["no"] = (
            INDICATORS_GUEST_PID.format(asked=wanted, ids=", ".join(ids), first=ids[0])
            if ids
            else INDICATORS_NO_PROCESS.format(asked=wanted)
        )
    return answer


def _asked_for(
    launched: Mapping[str, Any],
    report: dict[str, Any],
    normalised_by: Sequence[str] | None,
    indicators: SignatureIndicators,
) -> frozenset[str]:
    """The signatures the launch arguments asked for, by every indicator the report states."""
    from malspark.analysis.launch_ordered import asked_by_the_launch

    if not str(launched.get("launched_with") or "").strip():
        return frozenset()
    return asked_by_the_launch(
        launched,
        sandbox_processes(report, normalised_by=normalised_by).get("processes"),
        {name: indicators.resolved(name)[0] for name in indicators.names},
    )


def sandbox_signatures(
    report: dict[str, Any] | None,
    offset: int = 0,
    limit: int = 0,
    *,
    normalised_by: Sequence[str] | None = None,
    signature: Any = "",
    process: Any = None,
    contains: Any = "",
    room: int | None = None,
    launched: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The sandbox's own signature hits, with their severity, and their indicators.

    Reported as what they are — one detection engine's opinion — not folded
    into the verdict. A sandbox signature firing is evidence the agent weighs
    alongside everything else it found. Each row lists at most
    :data:`SIGNATURE_PIDS_SHOWN` of the processes the hit was seen in. Where the
    reader declares its source states indicators, each signature's count and
    the indicators themselves, each process they name resolved to the
    report's own row (:class:`SignatureIndicators`), follow every row in the
    room the rows leave within ``room`` characters for the whole answer
    (``SIGNATURE_ANSWER_CHARS`` unless the caller holds a smaller one), and
    only there (:func:`_with_indicators`): the rows are the rows an answer
    without indicators gives, so no row is left out for them. A row states
    itself only whether a process its indicators name is in the sample's
    process tree, and whether that one acted or was acted on
    (:meth:`SignatureIndicators.in_tree`, ``in_tree_as``); one of
    which no process is read says that whose act it is stays open (``act_of``), and one the
    launch arguments of a further detonation asked for says that there (``launched``:
    what a read of that detonation states of its launch;
    ``launch_ordered.asked_by_the_launch``). A call naming a
    ``signature``, a ``process`` id or a text it ``contains`` answers the
    matching indicators instead, one page from ``offset``
    (:func:`_indicator_page`).
    """
    from malspark.schemas.signature_indicators import SIGNATURE_ANSWER_CHARS

    room = SIGNATURE_ANSWER_CHARS if room is None else max(0, min(room, SIGNATURE_ANSWER_CHARS))
    if report is None or _no_sandbox_ran(report):
        return _no_report(report)
    signatures = place(report, "signatures")
    if not isinstance(signatures, list) or _absent_of(
        report, "signatures", normalised_by=normalised_by
    ):
        return _absent("signatures")
    if str(signature or "").strip() or process not in (None, "") or str(contains or ""):
        moved = _moved(report, "signatures")
        kept = room - (_size(moved) if moved else 0)
        found = _indicator_page(
            SignatureIndicators(report, normalised_by), signature, process, contains, offset, kept
        )
        return {**found, **moved} if "matched" in found else found
    rows: list[dict[str, Any]] = []
    page, meta = _page(signatures, offset, limit)
    indicators = SignatureIndicators(report, normalised_by) if page else None
    named: dict[str, None] = {}
    names_a_process: dict[str, bool] = {}
    asked: frozenset[str] = frozenset()
    if launched and indicators is not None and indicators.fields is not None:
        asked = _asked_for(launched, report, normalised_by, indicators)
    if page:
        for sig in page:
            if not isinstance(sig, dict):
                continue
            row = {
                "name": sig.get("name") or sig.get("signature") or "",
                "description": sig.get("description") or "",
                "severity": sig.get("severity"),
                "confidence": sig.get("confidence"),
            }
            references = sig.get("references")
            if _not_a_list(references):
                row["absent"] = ["references"]
            else:
                row["references"] = list(references or [])[:5]
            # The technique ids the sandbox itself tags the signature with, as
            # its report declares them, under the key the tool's declaration
            # reads technique ids from (``technique_ids``). Left out where the
            # sandbox declares none, so an answer without tags is as it was.
            tags = _signature_techniques(sig)
            if tags:
                row["technique_ids"] = tags
            # The processes the hit was seen in, by the pids its marks name
            # (``schemas.sandbox_document.signature_pids``): what places a
            # behaviour in one process of the tree. Left out where none is
            # named, so such an answer is as it was. Past the cap the list is
            # cut and ``pids_total`` says how many there are.
            pids = signature_pids(sig)
            if pids:
                if len(pids) > SIGNATURE_PIDS_SHOWN:
                    row["pids_total"] = len(pids)
                    pids = pids[:SIGNATURE_PIDS_SHOWN]
                row["pids"] = pids
            # Whether the hit is of the sample's processes, by those its
            # indicators name, on the row whether or not the room holds them.
            # What else they say follows every row, where the room allows
            # (:func:`_with_indicators`).
            if indicators is not None and indicators.stated(_signature_name(sig)):
                named[_signature_name(sig)] = None
                in_tree = indicators.in_tree(_signature_name(sig))
                if in_tree is not None:
                    row[SAMPLE_TREE_KEY] = in_tree
                as_what = indicators.in_tree_as(_signature_name(sig))
                if as_what is not None:
                    row[IN_TREE_AS_KEY] = as_what
            # Only where the reader declares where indicators stand: without it, a
            # process one names is not read.
            if not pids and indicators is not None and indicators.fields is not None:
                # Read once for a name, which many rows may share.
                name = _signature_name(sig)
                if name not in names_a_process:
                    names_a_process[name] = indicators.may_name_a_process(name)
                if not names_a_process[name]:
                    row[WHOSE_ACT_KEY] = WHOSE_ACT_NOT_STATED
            # Read from every indicator the report states: which of them the
            # room holds says nothing of what the arguments asked for.
            if _signature_name(sig) in asked:
                row[WHOSE_ACT_KEY] = ASKED_BY_THE_LAUNCH
            rows.append(row)
    answer: dict[str, Any] = {
        "signatures": rows,
        "total": len(signatures),
        **meta,
        **_rows_not_read(report, "signatures"),
        **_moved(report, "signatures"),
    }
    if indicators is not None and "next_offset" not in meta:
        # A signature only a task report lists has no row: on the page that
        # ends the rows it is announced after them, as the room allows.
        named.update(dict.fromkeys(indicators.task_only))
    if indicators is None or not named:
        return answer
    return _with_indicators(answer, list(named), indicators, room)


def sandbox_dropped_files(
    report: dict[str, Any] | None,
    offset: int = 0,
    limit: int = 0,
    *,
    normalised_by: Sequence[str] | None = None,
) -> dict[str, Any]:
    """The files and memory regions the sandbox dumped while the sample ran, by any process.

    Not the sample's files alone: each row names its process, and says whether
    that process is in the sample's process tree where the report settles it.
    A file's process is its writer; a memory region's row says it is a memory
    dump, and its process is the one whose memory was dumped. Where files carry
    an ending behind a complete file name, one line before the rows says how
    many do over the whole list, with how many different endings
    (``analysis.appended_endings``).
    """
    if report is None or _no_sandbox_ran(report):
        return _no_report(report)
    dropped = place(report, "dropped_files")
    if not isinstance(dropped, list):
        # A document written before the parts were declared named the list so.
        dropped = report.get("dropped_files")
    if (
        not isinstance(dropped, list)
        or {"dropped_files", "dropped"} & _unavailable(report)
        or "dropped_files" not in (_fills(normalised_by) or {"dropped_files"})
    ):
        return _absent("dropped_files")
    # The archive's members a generated launcher's run unpacked in the guest,
    # and the files the launcher's own process wrote or dumped
    # (``sandbox_report.attribute_the_launcher``): the platform's files, never
    # files the sample wrote, listed apart with which file each is. Every row
    # is in one of the two lists.
    platform: list[dict[str, Any]] = []
    written: list[Any] = []
    for entry in dropped:
        if isinstance(entry, dict) and entry.get(LINEAGE_KEY) == LINEAGE_LAUNCHER:
            platform.append(entry)
        else:
            written.append(entry)
    dropped = written
    rows: list[dict[str, Any]] = []
    guest = _guest_path_fields(normalised_by)
    reading = _reading(normalised_by)

    def _path(entry: dict[str, Any]) -> Any:
        # A path field the reader declares the guest's; never one it does not.
        declared = next((entry[f] for f in guest if entry.get(f)), "")
        return entry.get("filepath") or entry.get("guest_paths") or declared

    page, meta = _page(dropped, offset, limit)
    if page:
        trees = _trees_of(report, reading)
        for entry in page:
            if not isinstance(entry, dict):
                continue
            row = {
                "name": entry.get("name") or entry.get("filepath") or "",
                "path": _path(entry),
                "size": dropped_size(entry, reading),
                "sha256": entry.get("sha256"),
                "type": entry.get("type"),
            }
            # The sandbox's own labels for the row, where it gives them.
            for key in _DROPPED_FACT_KEYS:
                if entry.get(key) not in (None, ""):
                    row[key] = entry[key]
            row.update(_memory_dump(entry, reading))
            # The processes the sandbox names for the row, where it does, and
            # their side: which tree wrote a file is what makes it the sample's.
            row.update(_writer(entry, reading))
            row.update(_side(row, entry, trees))
            if entry.get(LINEAGE_KEY):
                row[LINEAGE_KEY] = entry[LINEAGE_KEY]
                if entry.get(LINEAGE_REASON_KEY):
                    row[LINEAGE_REASON_KEY] = entry[LINEAGE_REASON_KEY]
            # A file the sample wrote that holds an archive member's digest
            # away from its place, or sits at its place changed: said so.
            if isinstance(entry.get(MEMBER_FACT_KEY), dict):
                row[MEMBER_FACT_KEY] = entry[MEMBER_FACT_KEY]
            rows.append(row)
    # Said before the rows: a page of them shows neither how many files carry
    # an ending nor how many endings there are.
    endings = endings_of(
        _name_of(_path(entry)) or str(entry.get("name") or "")
        for entry in dropped
        if isinstance(entry, dict) and not is_memory_region(entry, reading)
    ).sentence()
    answer: dict[str, Any] = {
        **({APPENDED_ENDINGS_KEY: endings} if endings else {}),
        "dropped": rows,
        "total": len(dropped),
        **_regions_counted(dropped, reading),
        **_rows_not_read(report, "dropped_files"),
        **meta,
        **_times_unit(rows),
    }
    if platform:
        answer["platform_files_total"] = len(platform)
        answer["platform_files"] = [
            {
                "name": entry.get("name") or entry.get("filepath") or "",
                "path": _path(entry),
                "sha256": entry.get("sha256"),
                LINEAGE_KEY: entry.get(LINEAGE_KEY),
                LINEAGE_REASON_KEY: entry.get(LINEAGE_REASON_KEY) or "",
                **_memory_dump(entry, reading),
                # The process that wrote it, where the sandbox names one: a
                # file the launcher's process wrote is listed with its writer.
                **_writer(entry, reading),
            }
            for entry in platform
        ]
    return answer


def _name_of(path: Any) -> str:
    """A row's path as one text: the first it states, where it states several."""
    first = path[0] if isinstance(path, list) and path else path
    return first if isinstance(first, str) else ""


# The labels a sandbox puts on a dropped file's row, kept as the row states
# them; what a label means is the sandbox's to say, and is not read here.
_DROPPED_FACT_KEYS = ("kind", "origin")


def _memory_dump(entry: dict[str, Any], reading: Any) -> dict[str, Any]:
    """What a row that is a dumped memory region states of itself; ``{}`` for a file's."""
    return {"operation": MEMORY_DUMP} if is_memory_region(entry, reading) else {}


def _regions_counted(dropped: list[Any], reading: Any) -> dict[str, int]:
    """How many of the whole list's rows are memory regions, 0 included.

    Stated in every answer: a reader of one that does knows a row without
    ``operation`` for a file (``sandbox_report.dumped_from_memory``).
    """
    _files, regions, _launcher = dropped_split(dropped, reading)
    return {MEMORY_REGIONS_KEY: regions}


def _trees_of(report: dict[str, Any], reading: Any) -> ProcessTrees:
    """The sample's process tree in each task of the report's process list.

    Each process stands where the process view states it
    (:func:`_tree_statements`), so one list says one thing of a process.
    """
    held = place(report, "processes")
    processes = held if isinstance(held, list) else []
    fields = getattr(reading, "signature_indicators", None)
    paths = fields.guest_pid if fields is not None else ()
    rows = zip(
        processes,
        process_lineage(processes),
        _tree_statements(report, processes, reading),
        strict=True,
    )
    nodes = [
        {**node, SAMPLE_TREE_KEY: in_tree, "guest_pid": _guest_pid_at(proc, paths) or ""}
        for proc, node, in_tree in rows
        if isinstance(proc, dict)
    ]
    return sample_process_trees(nodes)


def _side(row: dict[str, Any], entry: dict[str, Any], trees: ProcessTrees) -> dict[str, bool]:
    """Whether the row's process is in the sample's tree; ``{}`` where that is not settled.

    A row the launch record leaves unsettled is not placed by the listing.
    """
    if not row.get("pids") or entry.get(LINEAGE_KEY):
        return {}
    side = side_of_processes(trees, row["pids"], row.get("task") or "")
    return {} if side is None else {SAMPLE_TREE_KEY: side}


def _writer(entry: dict[str, Any], reading: Any) -> dict[str, Any]:
    """The process a dropped-file record names: ``pids``, ``task``, ``guest_pid``.

    A file's writer; for a memory region, the process whose memory was dumped.

    The writer's ids are read from every field the job's reader declares
    holds one, else the generic fields
    (``schemas.sandbox_report.dropped_writer``); the task the reader listed
    the row in, and the guest's pid of the writer where the reader declares
    the field that holds it and it is another number, stand beside them: one
    process identity (``schemas.process_identity``). ``{}`` for a row naming
    no writer.
    """
    from malspark.schemas.sandbox_report import dropped_writer

    pids, guest = dropped_writer(entry, reading)
    if not pids:
        return {}
    out: dict[str, Any] = {"pids": pids}
    task = entry.get(PROCESS_TASK_KEY)
    if task:
        out["task"] = str(task)
    if guest:
        out["guest_pid"] = guest
    return out


# Registry APIs, and what each one does to the key it names. A call the table
# does not know is still reported, as ``access`` — the key it touched is the
# fact, and guessing the verb would be worse than saying the honest word.
_REGISTRY_OPS: dict[str, str] = {
    "regsetvalueexa": "modify",
    "regsetvalueexw": "modify",
    "ntsetvaluekey": "modify",
    "regcreatekeyexa": "create",
    "regcreatekeyexw": "create",
    "ntcreatekey": "create",
    "regdeletekeya": "delete",
    "regdeletekeyw": "delete",
    "regdeletekeyexa": "delete",
    "regdeletekeyexw": "delete",
    "regdeletevaluea": "delete",
    "regdeletevaluew": "delete",
    "ntdeletekey": "delete",
    "ntdeletevaluekey": "delete",
    "regqueryvalueexa": "query",
    "regqueryvalueexw": "query",
    "ntqueryvaluekey": "query",
    "regopenkeyexa": "query",
    "regopenkeyexw": "query",
    "ntopenkey": "query",
    "ntopenkeyex": "query",
}

# What a call says it did, where the operation its API names is only what it
# may do: for each such operation, the argument the outcome is filed under and
# what each recorded value means. A create call opens the key when it already
# exists and says so in its disposition (1 created a new key, 2 opened an
# existing one), and a key only opened was read, not created. A call that
# records no outcome, or one this table does not know, keeps its API's
# operation.
_REGISTRY_OUTCOMES: dict[str, tuple[str, dict[int, str]]] = {
    "create": ("Disposition", {1: "create", 2: "query"}),
}

# A write the call itself reports as failed (``status`` false) changed
# nothing: the key was reached and that is all, so it is recorded as bare
# access, which any read or write of the key replaces.
_FAILED_WRITE = "access"

# What one operation on a key says, against another on the same key: the bare
# fact of access least, a read more, a write most.
_REGISTRY_OP_WEIGHT: dict[str, int] = {
    "access": 0,
    "query": 1,
    "create": 2,
    "modify": 2,
    "delete": 2,
}

# The argument names each reader takes its value from, most wanted first: a
# call's own argument order never decides. A registry key is a full path before
# a subkey and a subkey before the bare hive handle (``Registry``), which is
# the key only for a call that names nothing else; a value is what was written
# or, for a query, what was read (``Data``, or ``Information`` for the native
# value query); a value's name is what a write names the value it wrote under;
# a service is its name, under either spelling, before its display name or the
# binary it runs.
_REGISTRY_KEY_ARGS = ("FullName", "KeyName", "ObjectAttributes", "SubKey", "Registry")
_REGISTRY_VALUE_ARGS = ("Buffer", "Data", "ValueData", "Value", "Information")
_REGISTRY_VALUE_NAME_ARGS = ("ValueName", "lpValueName")
# The operations that change one value, whose row is the value's own.
_VALUE_OPERATIONS = frozenset({"create", "modify", "delete"})
_MUTEX_APIS = frozenset({"ntcreatemutant", "ntopenmutant", "createmutexa", "createmutexw"})
# The mutex APIs that create one: only a creation names the process that made
# the mutex. An open, or a create that found the mutex already there, names a
# process that used someone's mutex.
_MUTEX_CREATE_APIS = frozenset({"ntcreatemutant", "createmutexa", "createmutexw"})
# What a create says when the object already existed: the native status
# STATUS_OBJECT_NAME_EXISTS as its return, and ERROR_ALREADY_EXISTS as the
# Win32 call's last error, by number or by name.
_NT_NAME_EXISTS = 0x40000000
_WIN32_ALREADY_EXISTS = 183
_EXISTED_WORDS = ("OBJECT_NAME_EXISTS", "ALREADY_EXISTS")
_LAST_ERROR_KEYS = ("last_error", "lasterror", "LastError")
_MUTEX_ARGS = ("MutexName", "lpName", "ObjectAttributes", "Name")
_SERVICE_CREATE_APIS = frozenset({"createservicea", "createservicew"})
_SERVICE_START_APIS = frozenset({"startservicea", "startservicew"})
_SERVICE_APIS = _SERVICE_CREATE_APIS | _SERVICE_START_APIS
_SERVICE_ARGS = ("ServiceName", "lpServiceName", "DisplayName", "BinaryPathName")
# How a report writes that a call did what it was made for, and that it did not: a yes or no, a
# one or a zero, a word. Any other status says neither.
_CALL_WORKED = frozenset({"true", "1", "success", "successful", "succeeded", "ok"})
_CALL_FAILED = frozenset({"false", "0", "fail", "failure", "failed", "error"})


def _calls(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Every API call the report recorded, however it filed them.

    A report may carry a flat call list and also one list per process; a
    report that has both would double-count, so the flat list wins when it is
    there.
    """
    flat = place(report, "calls")
    if isinstance(flat, list) and flat:
        return [row for row in flat if isinstance(row, dict)]
    out: list[dict[str, Any]] = []
    for proc in _list_at(report, "processes") or []:
        if isinstance(proc, dict):
            out.extend(row for row in _calls_of(proc) if isinstance(row, dict))
    return out


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _argument(call: dict[str, Any], names: tuple[str, ...]) -> str:
    """The text of the first of ``names``, in that order, this call carries.

    Whichever shape the call filed its arguments in; see ``call_arguments``.
    """
    value = pick_argument(call.get("arguments"), names, accept=_text)
    return value.strip() if isinstance(value, str) else ""


def _call_worked(call: dict[str, Any]) -> bool | None:
    """Whether the report says the call did what it was made for; ``None`` where it does not say."""
    status = str(call.get("status")).strip().lower()
    return True if status in _CALL_WORKED else False if status in _CALL_FAILED else None


def _summary_list(report: dict[str, Any], name: str) -> list[str]:
    """The text entries of the behaviour summary's part ``name``."""
    values = place(report, name)
    return [str(v) for v in values if isinstance(v, str)] if isinstance(values, list) else []


def _registry_operation(call: dict[str, Any], operation: str) -> str:
    """What ``call`` did to its key: its API's operation, as the call's own outcome refines it."""
    if operation != "query" and call.get("status") is False:
        return _FAILED_WRITE
    outcome = _REGISTRY_OUTCOMES.get(operation)
    if outcome is None:
        return operation
    name, meanings = outcome
    code = _outcome_code(pick_argument(call.get("arguments"), (name,)))
    return operation if code is None else meanings.get(code, operation)


def _outcome_code(recorded: Any) -> int | None:
    """An outcome a call recorded, as the number it is: filed as an integer or as text.

    Text is read as written, a ``0x`` prefix as hexadecimal and leading zeros
    as decimal (``"02"`` is 2); anything else is no outcome.
    """
    if isinstance(recorded, bool):
        return None
    if isinstance(recorded, int):
        return recorded
    if not isinstance(recorded, str):
        return None
    text = recorded.strip()
    for base in (0, 10):
        try:
            return int(text, base)
        except ValueError:
            continue
    return None


def sandbox_registry_ops(
    report: dict[str, Any] | None,
    limit: int = 0,
    offset: int = 0,
    *,
    normalised_by: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Registry keys the recorded processes touched, with the operation and the value written.

    Two sources, because sandboxes fill them unevenly: the behaviour summary's
    key list, which says a key was touched and nothing else, and the registry
    API calls themselves, which say what was done and what was written. The
    call wins where both name the same key — an operation is worth more than
    the bare fact of access — and for the same reason a read never replaces a
    write: a key created, modified or deleted and then read stays the write,
    with what was written, and a read that saw no value leaves an earlier
    read's value standing. Between writes the later one in the report's order
    stands; that order is the report's process by process, not time. A row
    is a key and the value an operation names: two values written to one
    key are a row each, with the value's name, what was done to it and the
    pids of the calls that did it; how many rows only read or open a key, and
    how many of those each process is behind, is said once beside the rows
    (``rows_read_only``, ``read_by``), and on none of them where one process
    is behind them all; a delete of one value is that value's
    row; an operation that names no value is the key's own row, which a read
    leaves out beside a value's write.

    A call's own outcome refines what its API may do (``_REGISTRY_OUTCOMES``):
    a create that opened an existing key is a read. A write the call reports as
    failed is bare access, without the value it did not write.
    """
    if report is None or _no_sandbox_ran(report):
        return _no_report(report)
    missing = _absent_of(report, "registry", "calls", normalised_by=normalised_by)
    if missing is not None:
        return missing
    # Each key's rows, by the name of the value an operation names (``""``
    # for one that names none), in the order first met.
    rows: dict[str, dict[str, dict[str, Any]]] = {}
    # The pids of the calls behind each row's operation: a row names the
    # processes that did what it says, where the report kept the pid.
    pids: dict[tuple[str, str, str], set[str]] = {}
    summary_only: set[str] = set()
    for key in _summary_list(report, "registry"):
        if key not in rows:
            rows[key] = {"": {"key": key, "operation": "access", "value": None}}
            summary_only.add(key)
    for pid, call in _calls_by_process(report):
        api = str(call.get("api") or "")
        # Zw* and Nt* are the same native call; the table lists the Nt name.
        name = api.lower()
        if name.startswith("zw"):
            name = "nt" + name[2:]
        listed = _REGISTRY_OPS.get(name)
        if listed is None:
            continue
        key = _argument(call, _REGISTRY_KEY_ARGS)
        if not key:
            continue
        operation = _registry_operation(call, listed)
        value = _argument(call, _REGISTRY_VALUE_ARGS) or None
        if operation == _FAILED_WRITE:
            value = None
        # A write or a delete names the value it changed, where the call
        # carries the name: that value's own row.
        named = _argument(call, _REGISTRY_VALUE_NAME_ARGS) if operation in _VALUE_OPERATIONS else ""
        if key in summary_only:
            # The call wins over the summary's bare fact of access.
            summary_only.discard(key)
            rows[key] = {}
        own = rows.setdefault(key, {})
        if pid:
            pids.setdefault((key, named, operation), set()).add(pid)
        before = own.get(named)
        if before is not None:
            if _REGISTRY_OP_WEIGHT[operation] < _REGISTRY_OP_WEIGHT[before["operation"]]:
                continue
            if operation == before["operation"] == "query" and value is None:
                continue
        own[named] = {"key": key, "operation": operation, "value": value}
        if named:
            own[named]["value_name"] = named
    # Each row, with the processes behind it and whether it changes nothing.
    ordered: list[tuple[dict[str, Any], set[str], bool]] = []
    # The processes behind the rows that change nothing, which are most of a
    # report's, and how many of those rows each is behind.
    readers: Counter[str] = Counter()
    read_rows = 0
    for key, own in rows.items():
        # A read that names no value says nothing beside a value's write.
        most = max(_REGISTRY_OP_WEIGHT[row["operation"]] for row in own.values())
        for named, row in own.items():
            if not named and len(own) > 1 and _REGISTRY_OP_WEIGHT[row["operation"]] < most:
                continue
            made_by = pids.get((key, named, row["operation"])) or set()
            reads = row["operation"] not in _VALUE_OPERATIONS | {"create"}
            if reads:
                readers.update(made_by)
                read_rows += 1
            ordered.append((row, made_by, reads))
    # One process behind every such row is named beside them alone; else a row names its own.
    alone = list(readers.values()) == [read_rows]
    page, meta = _page(
        [
            {**row, "pids": sorted(made_by)} if made_by and not (reads and alone) else row
            for row, made_by, reads in ordered
        ],
        offset,
        limit,
    )
    return {
        "registry": page,
        "total": len(ordered),
        **meta,
        **_readers_said(readers, read_rows),
        **_calls_not_read(report, "registry", normalised_by=normalised_by),
    }


def _readers_said(readers: Counter[str], rows: int) -> dict[str, Any]:
    """What the registry answer says of the processes whose calls only read or opened a key.

    How many rows only read or open one (``rows``), and how many of them each
    process is behind (:data:`SIGNATURE_PIDS_SHOWN` of them, the busiest
    first, with how many there are where that is not all). ``{}`` where the
    report names no process behind any of them.
    """
    if not readers:
        return {}
    shown = sorted(readers.items(), key=lambda one: (-one[1], len(one[0]), one[0]))
    out: dict[str, Any] = {
        "rows_read_only": rows,
        "read_by": dict(shown[:SIGNATURE_PIDS_SHOWN]),
    }
    if len(shown) > SIGNATURE_PIDS_SHOWN:
        out["read_by_total"] = len(shown)
    return out


# How many of an API's calling processes one row names, in name order.
_CALLERS_PER_API = 8
# How much of one call's arguments a row quotes; a longer one ends in the cut mark.
_FIRST_ARGS_CHARS = 400


def _calls_by_process(report: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Every API call with the pid that made it, ``""`` when the report lost it.

    The same walk as :func:`_calls`, keeping the process each nested list
    belongs to; a flat call list carries its pid on the row or not at all.
    """
    flat = place(report, "calls")
    if isinstance(flat, list) and flat:
        return [(str(stated_id(row) or ""), row) for row in flat if isinstance(row, dict)]
    out: list[tuple[str, dict[str, Any]]] = []
    for proc in _list_at(report, "processes") or []:
        if isinstance(proc, dict):
            pid = str(stated_id(proc) or "")
            out.extend((pid, row) for row in _calls_of(proc) if isinstance(row, dict))
    return out


# What the API view says where the reader left calls of the report out.
_COUNTS_ARE_A_FLOOR = (
    "Each count is at least that many: the report holds API calls that could not be "
    "counted under a process."
)


def _calls_by_holder(report: dict[str, Any]) -> list[tuple[str, str | None, dict[str, Any]]]:
    """Every API call with its process's pid and name.

    A call nested under a process belongs to that row, whose own name it takes
    even where the guest reused the pid. The flat list is read only where no
    process holds calls: its rows carry a pid or nothing, and no name (``None``).
    """
    nested = [
        (_pid_text(proc), str(proc.get("process_name") or proc.get("name") or ""), row)
        for proc in _list_at(report, "processes") or []
        if isinstance(proc, dict)
        for row in _calls_of(proc)
        if isinstance(row, dict)
    ]
    if nested:
        return list(nested)
    return [
        (_pid_text(row), None, row)
        for row in _list_at(report, "calls") or []
        if isinstance(row, dict)
    ]


def _pid_text(row: dict[str, Any]) -> str:
    """The pid a row states under either of its names, as text; ``""`` where it states none."""
    for key in PROCESS_ID_KEYS:
        pid = row.get(key)
        if pid not in (None, ""):
            return str(pid)
    return ""


def _stated_counts(report: dict[str, Any]) -> dict[tuple[str, str], int]:
    """``(pid, api)`` to the count the sandbox's own statistics state for the pair."""
    stated: dict[tuple[str, str], int] = {}
    apistats = place(report, "apistats")
    for pid, stats in apistats.items() if isinstance(apistats, dict) else ():
        for api, count in stats.items() if isinstance(stats, dict) else ():
            try:
                stated[(str(pid), str(api))] = int(count)
            except (TypeError, ValueError, OverflowError):
                continue
    return stated


def _calls_left_uncounted(report: dict[str, Any], process: str | None) -> bool:
    """Whether calls of ``process`` (of any where none is asked) are missing from its counts.

    The reader's word for the calls it left out (:data:`CALLS_NOT_COUNTED_KEY`),
    or a process whose ``calls`` is no list. The latter misses nothing where
    the flat list is the one read (:func:`_calls_by_holder`), or where the
    sandbox's own statistics hold counts of that process and every one can be
    read; an entry that holds none states nothing.
    """
    if report.get(CALLS_NOT_COUNTED_KEY):
        return True
    rows = [proc for proc in _list_at(report, "processes") or [] if isinstance(proc, dict)]
    lost = [proc for proc in rows if _not_a_list(proc.get("calls"))]
    if not lost:
        return False
    nested = any(isinstance(row, dict) for proc in rows for row in _calls_of(proc))
    if _list_at(report, "calls") and not nested:
        return False
    stated = _stated_counts(report)
    apistats = place(report, "apistats")
    whole = {
        str(key).lower()
        for key, stats in (apistats.items() if isinstance(apistats, dict) else ())
        if isinstance(stats, dict)
        and stats
        and all((str(key), str(api)) in stated for api in stats)
    }
    wanted = (process or "").strip().lower()
    for proc in lost:
        called = str(proc.get("process_name") or proc.get("name") or "")
        known = {_pid_text(proc).lower(), called.lower()}
        # The neutral report writes a pid the sandbox did not state as 0.
        if (not wanted or wanted in known) and not (known - {"", "0"}) & whole:
            return True
    return False


def _api_counts(
    report: dict[str, Any], process: str | None
) -> tuple[dict[str, int], dict[str, set[str]], dict[str, dict[str, Any]], int, list[str]]:
    """Per API of ``process`` (every one where none is asked): its count, callers and first call.

    A count is the sandbox's own where its statistics state the pair of pid
    and API, else the number of calls the report lists for it. A pid several
    processes held names none of them: its calls are told apart by the row
    each is nested under, and its statistics, which are not, are read only
    where no process is asked by name. Statistics under a process's name, read
    without case, are that process's. A call whose row states no pid is
    counted already where statistics under its process's name, or under a key
    that no process row holds, state its API. Also how many calls carry neither
    a pid nor a process while one is asked, and the shared pids whose
    statistics state more calls than are listed under their rows.
    """
    wanted = (process or "").strip().lower()
    names: dict[str, set[str]] = {}
    # By a process's name, in lower case: the pids its rows state, and one spelling.
    pids: dict[str, set[str]] = {}
    spelt: dict[str, str] = {}
    # The neutral report writes a pid the sandbox did not state as 0.
    no_pid = ("", "0")
    # Per API, how many named rows that state no pid list it.
    nameless: Counter[str] = Counter()
    for proc in _list_at(report, "processes") or []:
        if isinstance(proc, dict):
            called = str(proc.get("process_name") or proc.get("name") or "")
            own_pid = _pid_text(proc)
            names.setdefault(own_pid, set()).add(called)
            if called:
                pids.setdefault(called.lower(), set()).add(own_pid.lower())
                spelt.setdefault(called.lower(), called)
            if called and own_pid in no_pid:
                rows = [row for row in _calls_of(proc) if isinstance(row, dict)]
                nameless.update({str(row.get("api") or "") for row in rows})

    def label(pid: str) -> str:
        """The one name every process that held ``pid`` has, else ``pid``, spelt as a row does."""
        held = {one.lower(): one for one in sorted(names.get(pid, ()))} if pid else {}
        return (next(iter(held.values())) if len(held) == 1 else "") or spelt.get(pid.lower(), pid)

    def asked(pid: str, called: str | None) -> bool:
        return not wanted or wanted in {
            pid.lower(),
            (label(pid) if called is None else called).lower(),
        }

    def shared_with_asked(pid: str) -> bool:
        """Whether the asked name is one of several that held ``pid``."""
        held = {one.lower() for one in names.get(pid, set())}
        return bool(wanted) and wanted != pid.lower() and len(held) > 1 and wanted in held

    calls = _calls_by_holder(report)
    listed = Counter(
        (pid, str(call.get("api") or "")) for pid, called, call in calls if called is not None
    )
    stated = _stated_counts(report)
    owned = {pid.lower() for pid in names if pid not in no_pid}.union(pids)
    unheld = Counter(api for key, api in stated if key.lower() not in owned)
    # The pairs whose stated count is in the answer, each key in lower case.
    taken: set[tuple[str, str]] = set()
    counts: dict[str, int] = {}
    callers: dict[str, set[str]] = {}
    shared: dict[str, None] = {}
    for (pid, api), count in stated.items():
        if shared_with_asked(pid):
            if count > listed[(pid, api)]:
                shared[pid] = None
            continue
        # A name that one pid alone holds answers for that pid too.
        if not asked(pid, None) and pids.get(pid.lower()) != {wanted}:
            continue
        counts[api] = counts.get(api, 0) + count
        taken.add((pid.lower(), api))
        # The rows that hold the calls name their own process below: under a
        # shared pid, and where every key no process row holds can be one of them.
        by_row = len(names.get(pid, ())) > 1 and (pid, api) in listed
        if not wanted and pid.lower() not in owned:
            by_row = unheld[api] <= nameless[api]
        if label(pid) and not by_row:
            callers.setdefault(api, set()).add(label(pid))

    stated_apis = {api for _pid, api in taken}
    unowned_apis = {api for key, api in taken if key not in owned}
    first_call: dict[str, dict[str, Any]] = {}
    left_out = 0
    for pid, holder, call in calls:
        api = str(call.get("api") or "")
        if not api:
            continue
        if wanted and not pid and not holder:
            # With a process asked for, a call the report gave no process cannot
            # be said to be that process's: left out rather than listed under it.
            left_out += 1
            continue
        if holder is None and shared_with_asked(pid):
            shared[pid] = None
            continue
        if not asked(pid, holder):
            continue
        # Counted already where the statistics state it: under its pid or its
        # process's name, or, for a call that states no pid, under a key it can
        # be of: any for a flat one, one no process row holds for a nested one.
        caller = holder or label(pid)
        called = caller.lower()
        by_stats = (pid.lower(), api) in taken or (called, api) in taken
        if not by_stats and pid in no_pid:
            by_stats = api in (stated_apis if holder is None else unowned_apis)
            # More such keys than rows: the row is one of the processes they name.
            if by_stats and holder and unheld[api] > nameless[api]:
                caller = ""
        counts.setdefault(api, 0)
        if not by_stats:
            counts[api] += 1
        if caller:
            callers.setdefault(api, set()).add(caller)
        first_call.setdefault(api, call)
    return counts, callers, first_call, left_out, sorted(shared)


def sandbox_api_calls(
    report: dict[str, Any] | None,
    process: str | None = None,
    name: str | None = None,
    limit: int = 0,
    offset: int = 0,
    *,
    normalised_by: Sequence[str] | None = None,
) -> dict[str, Any]:
    """The API-call histogram, with the first call of each API.

    The call stream itself is where a behaviour report's bulk is, so what comes
    back is one row per API rather than one per call: the name, the module the
    sandbox resolved it from when it recorded one, the first eight processes
    that made it by name, how often (the sandbox's own count where it states
    one, else the calls it lists), and the arguments and time of the first
    call, which is usually the one that says what the sample was after.
    ``process`` narrows by pid or process name, ``name`` by a substring of the
    API name.

    What the sandbox recorded and nothing else. The rows used to carry a
    behaviour category and a suspicious flag copied from the import table,
    which was this tool doing the analysis; what an API is used for is the
    knowledge server's ``api_capability`` question, asked when the model
    decides the answer matters.
    """
    if report is None or _no_sandbox_ran(report):
        return _no_report(report)
    missing = _absent_of(report, "apistats", "calls", normalised_by=normalised_by)
    if missing is not None:
        return missing

    counts, callers, first_call, left_out, shared = _api_counts(report, process)
    wanted_name = (name or "").strip().lower()

    rows: list[dict[str, Any]] = []
    for api, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        if wanted_name and wanted_name not in api.lower():
            continue
        call = first_call.get(api, {})
        arguments = call.get("arguments")
        module = call.get("dll") or call.get("module")
        seen = call.get("timestamp") or call.get("time")
        rows.append(
            {
                "api": api,
                "dll": str(module) if module else None,
                "processes": sorted(callers.get(api, set()))[:_CALLERS_PER_API],
                # How many processes called it, beside the few named.
                "process_count": len(callers.get(api, set())),
                "count": count,
                "first_args": marked_cut(str(arguments), _FIRST_ARGS_CHARS) if arguments else "",
                "first_seen": str(seen) if seen not in (None, "") else None,
            }
        )
    page, meta = _page(rows, offset, limit)
    answer: dict[str, Any] = {"apis": page, "total": len(rows), **meta}
    if left_out:
        # Said, not dropped: these calls may be the asked process's.
        answer["left_out_without_pid"] = left_out
    if shared:
        answer["left_out_shared_pids"] = shared
    if _calls_left_uncounted(report, process):
        answer["counts_statement"] = _COUNTS_ARE_A_FLOOR
        answer.update(_rows_not_read(report, "calls"))
        # A reader that left calls out counted the statistics from the others.
        counted = ["apistats"] if report.get(CALLS_NOT_COUNTED_KEY) else []
        answer["read_in_part"] = ["calls", *counted]
    return answer


def _created_the_mutex(call: dict[str, Any]) -> bool:
    """Whether a mutex call created its mutex: a create API whose recorded status says so.

    A create the call says found the mutex already there opened it, and one
    it says failed made nothing. A call that records no status is taken at its
    API's word.
    """
    api = str(call.get("api") or "").lower()
    if api not in _MUTEX_CREATE_APIS or call.get("status") is False:
        return False
    said = [call.get("pretty_return"), *(call.get(key) for key in _LAST_ERROR_KEYS)]
    if api.startswith("nt"):
        said.append(call.get("return"))
        if _outcome_code(call.get("return")) == _NT_NAME_EXISTS:
            return False
    elif any(_outcome_code(call.get(key)) == _WIN32_ALREADY_EXISTS for key in _LAST_ERROR_KEYS):
        return False
    return not any(
        word in str(value).upper() for value in said if value is not None for word in _EXISTED_WORDS
    )


def sandbox_mutexes(
    report: dict[str, Any] | None,
    offset: int = 0,
    limit: int = 0,
    *,
    normalised_by: Sequence[str] | None = None,
) -> dict[str, Any]:
    """The named mutexes the recorded processes created or opened.

    A mutex name is often the one durable string a family carries across
    builds, which is why it gets a tool of its own rather than a filter over
    the call stream.
    """
    if report is None or _no_sandbox_ran(report):
        return _no_report(report)
    missing = _absent_of(report, "summary.mutexes", "calls", normalised_by=normalised_by)
    if missing is not None:
        return missing
    names: list[str] = list(_summary_list(report, "summary.mutexes"))
    pids: dict[str, set[str]] = {}
    for pid, call in _calls_by_process(report):
        if str(call.get("api") or "").lower() not in _MUTEX_APIS:
            continue
        name = _argument(call, _MUTEX_ARGS)
        if name and name not in names:
            names.append(name)
        if name and pid and _created_the_mutex(call):
            pids.setdefault(name, set()).add(pid)
    page, meta = _page(names, offset, limit)
    answer: dict[str, Any] = {
        "mutexes": page,
        "total": len(names),
        **meta,
        **_calls_not_read(report, "summary.mutexes", normalised_by=normalised_by),
    }
    # The processes whose calls named each mutex, where the report kept the
    # pid; a name only the summary lists has none.
    by_name = {name: sorted(pids[name]) for name in page if name in pids}
    if by_name:
        answer["pids"] = by_name
    return answer


def sandbox_services_and_tasks(
    report: dict[str, Any] | None,
    offset: int = 0,
    limit: int = 0,
    *,
    normalised_by: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Services installed or started, scheduled tasks, and the commands run.

    Three answers in one call because they are one question — what did the
    sample arrange to happen again — and an agent that had to make three calls
    to ask it would routinely make one and miss the other two.

    A machine starts its own services in every run, so the services of a page
    the report says were created are named again under ``created_services`` and
    those it lists as started, or a call was made to start, under
    ``started_services``, each where there is any: only the first is something
    arranged (``ledger_projection``). A call to create one that the report
    says failed created none, whatever else lists the service, and one whose
    outcome it does not say is no word that it was created: such a service
    stands under ``services`` alone.
    """
    if report is None or _no_sandbox_ran(report):
        return _no_report(report)
    missing = _absent_of(
        report,
        "summary.created_services",
        "summary.started_services",
        "summary.executed_commands",
        "calls",
        normalised_by=normalised_by,
    )
    if missing is not None:
        return missing
    listed: list[str] = _summary_list(report, "summary.created_services")
    started: list[str] = _summary_list(report, "summary.started_services")
    services: list[str] = [*listed, *started]
    # The services calls were made to create, by what the report says came of them.
    made: dict[bool | None, set[str]] = {True: set(), False: set(), None: set()}
    commands: list[str] = list(_summary_list(report, "summary.executed_commands"))
    tasks: list[str] = [cmd for cmd in commands if "schtasks" in cmd.lower()]
    for call in _calls(report):
        api = str(call.get("api") or "").lower()
        if api in _SERVICE_APIS:
            name = _argument(call, _SERVICE_ARGS)
            if not name:
                continue
            services.append(name)
            if api in _SERVICE_START_APIS:
                started.append(name)
            else:
                made[_call_worked(call)].add(name)
    created = made[True] | (set(listed) - made[False])
    deduped_services = list(dict.fromkeys(services))
    out: dict[str, Any] = {"total": len(deduped_services) + len(tasks) + len(commands)}
    # A list whose own parts the report does not hold is named absent, never answered empty.
    sources = {
        "services": ("summary.created_services", "summary.started_services", "calls"),
        "tasks": ("summary.executed_commands",),
        "commands": ("summary.executed_commands",),
    }
    absent = {
        key: parts
        for key, parts in sources.items()
        if _absent_of(report, *parts, normalised_by=normalised_by)
    }
    if absent:
        out.update(_absent(*dict.fromkeys(part for parts in absent.values() for part in parts)))
    for key, rows in (("services", deduped_services), ("tasks", tasks), ("commands", commands)):
        if key in absent:
            continue
        page, meta = _page(rows, offset, limit)
        out[key] = page
        if meta:
            out[f"{key}_total"] = len(rows)
            if "next_offset" in meta:
                out[f"{key}_next_offset"] = meta["next_offset"]
    for key, held in (("created_services", created), ("started_services", set(started))):
        said = [name for name in out.get("services") or () if name in held]
        if said:
            out[key] = said
    own = ("summary.created_services", "summary.started_services")
    out.update(_calls_not_read(report, *own, normalised_by=normalised_by))
    return out


def sandbox_channels(
    report: dict[str, Any] | None, name: str = "", offset: int = 0, limit: int = 0
) -> dict[str, Any]:
    """The platform-namespaced channels a non-Windows guest publishes.

    ``android.permissions``, ``linux.systemd``, ``macos.launchd`` and whatever
    else a sandbox has to say that the report's other parts have no home for.
    Called with no name it lists what exists, which is how an agent discovers a
    channel it did not know to ask for. A report with no channels part is answered
    as one that does not hold it, whichever channel is asked for.
    """
    if report is None or _no_sandbox_ran(report):
        return _no_report(report)
    channels = place(report, "channels")
    if not isinstance(channels, dict):
        return _absent("channels")
    available = sorted(str(k) for k in channels)
    key = str(name).strip()
    if not key:
        return {"channels": available, "rows": []}
    if key not in channels:
        return {"error": f"no channel {key!r}", "channels": available}
    from malspark.schemas.sandbox_document import channel_rows

    # A kept block's items are each a row, built only for the page asked.
    rows = channel_rows(channels[key]) or []
    page, meta = _page(rows, offset, limit)
    return {"channel": key, "rows": page, "total": len(rows), **meta}


def sandbox_items(
    report: dict[str, Any] | None,
    section: str,
    pid: Any = None,
    contains: str = "",
    signature: str = "",
    ids: list[str] | str | None = None,
    *,
    sections: Any = None,
    normalised_by: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """The items of one section of the report, whole, each with its id and its report fields.

    Read-only over the report the job holds (``analysis.sandbox_sections``):
    no sandbox is asked anything. The filters combine; with none, every item
    of the section is answered. ``matched`` is how many items the filters
    keep, so an answer the guardrail shortens still says how many there are,
    and ``ids_not_read`` how many asked ids past the section's own size were
    not read. Nothing is summarised, ranked or labelled. ``sections`` is the
    report read once for the job (``items_tool`` holds it); without it the
    report is read for this call, as ``normalised_by`` produced it.
    """
    if report is None or _no_sandbox_ran(report):
        return _no_report(report)
    from malspark.analysis.sandbox_sections import (
        NO_PID_ROWS,
        SECTION_PREFIXES,
        Sections,
        pid_of,
    )

    name = str(section or "").strip().lower()
    if name not in SECTION_PREFIXES:
        return {"error": ITEMS_NO_SECTION, "sections": list(SECTION_PREFIXES)}
    found = sections if isinstance(sections, Sections) else Sections(report, normalised_by)
    held = found.sections[name]
    if held.no:
        return {"section": name, "no": held.no}
    wanted_pid = None
    if pid not in (None, ""):
        if not found.names_processes(name):
            return {"section": name, "no": NO_PID_ROWS.format(section=name)}
        wanted_pid = pid_of(pid.strip() if isinstance(pid, str) else pid)
        if wanted_pid is None:
            return {"error": ITEMS_BAD_PID, "section": name}
    if str(signature or "").strip() and name != "signatures":
        return {"error": ITEMS_SIGNATURE_SECTION, "section": name}
    listed = re.split(r"[\s,;]+", ids) if isinstance(ids, str) else ids
    asked = [i for i in listed if i] if isinstance(listed, list) else []
    kept = found.query(
        name,
        pid=wanted_pid,
        contains=str(contains or ""),
        signature=str(signature or ""),
        ids=asked,
    )
    answer: dict[str, Any] = {
        "section": name,
        "matched": len(kept.items),
        **(found.indicators_statement(kept.items) if name == "signatures" else {}),
        "items": kept.items,
        **_moved(report, name),
    }
    if held.in_part:
        answer["read_in_part"] = True
    if not kept.items and held.count:
        answer["searched"] = ITEMS_NONE_MATCHED.format(section=name, count=held.count)
    if kept.missing:
        answer["not_in_section"] = kept.missing
    if kept.missing_more:
        answer["more_not_in_section"] = kept.missing_more
    if kept.not_read:
        answer["ids_not_read"] = kept.not_read
    return answer


# What an answer the filters leave empty was looked for in.
ITEMS_NONE_MATCHED = (
    "the filters keep none of the {count} items of {section}; no other section was searched"
)
# What ``sandbox_items`` answers for an argument it cannot read.
ITEMS_NO_SECTION = "no such section in the sandbox report; the sections are listed"
ITEMS_BAD_PID = "pid is not a process id in digits"
ITEMS_SIGNATURE_SECTION = "the signature filter reads the signatures section only"

# The arguments that narrow a ``sandbox_items`` answer, named in the notice a
# shortened answer carries.
_ITEM_FILTERS = ("pid", "contains", "signature", "ids")


# The views of a detonation's report the source offers beside the item reader,
# by the tool each is offered as, in the order :func:`sandbox_tools` builds
# them. Every one is read through :func:`read_view`.
_VIEWS: dict[str, Callable[..., dict[str, Any]]] = {
    "sandbox_report_section": sandbox_report_section,
    "sandbox_processes": sandbox_processes,
    "sandbox_network": sandbox_network,
    "sandbox_signatures": sandbox_signatures,
    "sandbox_dropped_files": sandbox_dropped_files,
    "sandbox_registry_ops": sandbox_registry_ops,
    "sandbox_api_calls": sandbox_api_calls,
    "sandbox_mutexes": sandbox_mutexes,
    "sandbox_services_and_tasks": sandbox_services_and_tasks,
    "sandbox_channels": sandbox_channels,
}
# The views whose answer no reader's declaration shapes: they take none.
_UNDECLARED_VIEWS = frozenset({"sandbox_report_section", "sandbox_channels"})

_VIEW_READERS: tuple[str, ...] = tuple(_VIEWS)


def read_view(
    tool: str,
    report: dict[str, Any] | None,
    normalised_by: Sequence[str] | None,
    /,
    *args: Any,
    **kwargs: Any,
) -> dict[str, Any]:
    """``tool``'s view of ``report``, read with the reader that built the report.

    The one way a view is read: the pack, the read of a later detonation and
    an analyst's call each come here. ``normalised_by`` is that reader
    (``normalised_by_of``, ``DetonationRecord.normalised_by``), ``None`` where
    the run states none, and it is required: the reader's declaration says
    what a row's fields mean (``Reading``), and a read without it states
    another row for the same record.
    """
    view = _VIEWS[tool]
    if tool in _UNDECLARED_VIEWS:
        return view(report, *args, **kwargs)
    return view(report, *args, normalised_by=normalised_by, **kwargs)


def network_view(
    report: dict[str, Any] | None, normalised_by: Sequence[str] | None, /
) -> dict[str, Any]:
    """The whole network view of ``report``, read through :func:`read_view`.

    For a reader that holds a report and reads it as no tool's call (the
    report's network block), so it names no tool to read it.
    """
    return read_view("sandbox_network", report, normalised_by)


def processes_view(
    report: dict[str, Any] | None, normalised_by: Sequence[str] | None, /
) -> dict[str, Any]:
    """The whole processes view of ``report``, read through :func:`read_view`.

    For a reader that holds a report and looks its processes up as no tool's
    call (the pack's lookup of the command lines), so it names no tool to
    read them.
    """
    return read_view("sandbox_processes", report, normalised_by)


def api_calls_view(
    report: dict[str, Any] | None, normalised_by: Sequence[str] | None, /
) -> dict[str, Any]:
    """The whole API-calls view of ``report``, read through :func:`read_view`.

    For a reader that holds a report and looks its API names up as no tool's
    call (the pack's lookup of what the observed calls are known for), so it
    names no tool to read them.
    """
    return read_view("sandbox_api_calls", report, normalised_by)


def indicators_view(
    report: dict[str, Any] | None, normalised_by: Sequence[str] | None, /
) -> list[dict[str, Any]]:
    """Every indicator the signatures of ``report`` state, each as an answer lists it.

    What the signatures view has room for is the head of these: a reader that
    decides by who touched a value reads them all (``reporting.indicator_records``).
    ``[]`` where the view has no rows. Linear in the report.
    """
    if report is None or _no_sandbox_ran(report):
        return []
    if not isinstance(place(report, "signatures"), list) or _absent_of(
        report, "signatures", normalised_by=normalised_by
    ):
        return []
    indicators = SignatureIndicators(report, normalised_by)
    return [
        {INDICATOR_SIGNATURE: _written_name(name), **one}
        for name in indicators.names
        for one in indicators.resolved(name)[0]
    ]


# Every tool of this source that reads a detonation, each taking the
# ``detonation`` selector; ``request_detonation`` asks for one and reads none.
DETONATION_READERS: tuple[str, ...] = (*_VIEW_READERS, ITEMS_TOOL)

# What every reader says of its ``detonation`` argument, in its description.
_DETONATION_ARG = (
    "``detonation`` names a later detonation of the sample to read (d2, d3 and "
    "so on, as the pack's index and request_detonation name them); empty reads "
    "the job's own detonation (d1)."
)


def sandbox_tools(container: Any, agent: str | None = None) -> list[BaseTool]:
    """The sandbox tools, each closed over this job's report.

    Built per resolution rather than once per process: the report is the job's,
    and a tool cached across jobs would answer the previous sample's questions.
    Each reader takes an optional ``detonation`` selector: empty (or ``d1``)
    reads the job's own detonation, the report this closure holds; a later
    one (``d2``…) is read from ``container.detonations`` at the call, so a
    detonation carried out after the agent was built is readable by it. The
    selector is one of the call's arguments, so the ledger records which
    detonation a read was of, and a read of one detonation is never served
    from a read of another.
    """
    from langchain_core.tools import StructuredTool

    report = _report_of(container)
    normalised_by = normalised_by_of(container)

    def _views(tool: str, detonation: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """``tool``'s view of the report ``detonation`` selects; a later one's answer names it."""
        later, problem = selected(container, detonation)
        if problem:
            return {"error": problem, "tool": "sandbox"}
        if later is None:
            return read_view(tool, report, normalised_by, *args, **kwargs)
        if tool == "sandbox_signatures":
            kwargs["launched"] = {**later.stated(), **launch_facts(later)}
        answer = read_view(tool, later.report, later.normalised_by, *args, **kwargs)
        return {**later.stated(), **answer} if isinstance(answer, dict) else answer

    def _report_section(
        section: str, offset: int = 0, limit: int = 0, detonation: str = ""
    ) -> dict[str, Any]:
        """Read one top-level section of the sandbox report by name.

        ``offset`` and ``limit`` ask for one page (0 = every row); a page that
        stops short names the next offset.
        """
        return _views("sandbox_report_section", detonation, section, offset, limit)

    def _processes(offset: int = 0, limit: int = 0, detonation: str = "") -> dict[str, Any]:
        """List the processes the sandbox observed, with their command lines.

        A row marked ``staged_by_sandbox`` is where the sandbox started the submitted file from.
        ``sample_process_tree``: true in the sample's process tree, false
        outside it, left out where the report does not say. An answer that
        does not show every row lists first, in ``command_line_kinds``, the
        kinds of command line in the whole list, those of rows it does not
        show among them.

        ``offset`` and ``limit`` ask for one page (0 = every row); a page that
        stops short names the next offset.
        """
        return _views("sandbox_processes", detonation, offset, limit, room=_answer_room(sizer))

    def _network(offset: int = 0, limit: int = 0, detonation: str = "") -> dict[str, Any]:
        """List the DNS lookups, hosts, HTTP requests and endpoints observed.

        ``offset`` and ``limit`` ask for one page (0 = every row); a page that
        stops short names the next offset.
        """
        return _views("sandbox_network", detonation, offset, limit)

    def _signatures(
        offset: int = 0,
        limit: int = 0,
        signature: str = "",
        process: str = "",
        contains: str = "",
        detonation: str = "",
    ) -> dict[str, Any]:
        """List the sandbox's own signature hits and their severity, then their indicators.

        ``offset`` and ``limit`` ask for one page (0 = every row); a page that
        stops short names the next offset. A signature's indicators say which
        process did what to which. On a signature's row ``sample_process_tree``
        is true where at least one process its indicators name is in the
        sample's process tree; others may be outside it, and each indicator
        says which. False: every one is outside. ``in_tree_as`` says whether one
        of the tree is ``acting``, or only ``acted on`` by processes outside it.
        Where the answer has room after every row,
        ``indicators_stated`` maps each signature to how many the report
        states, as many indicators as fit follow in ``indicators``, and
        ``indicators_left_out`` says how many of each signature's are not
        listed and from which offset; otherwise the answer is the rows alone.
        ``signature`` (a name), ``process`` (the report's process id, acting or acted on)
        or ``contains`` (a text) lists the matching indicators instead, {page}
        per call from ``offset``, ``next_offset`` naming the next page.
        """
        return _views(
            "sandbox_signatures",
            detonation,
            offset,
            limit,
            signature=signature,
            process=process,
            contains=contains,
            room=_answer_room(sizer),
        )

    def _dropped_files(offset: int = 0, limit: int = 0, detonation: str = "") -> dict[str, Any]:
        """List the files and memory regions the sandbox dumped while the sample ran.

        By any process of the guest, not the sample alone. ``pids`` names a
        row's process and ``sample_process_tree`` says whether it is in the
        sample's process tree (true) or listed outside it (false); without it
        the report does not settle that. A row with ``operation`` "memory dump"
        is a memory region and no written file: its process is the one whose
        memory was dumped. ``memory_regions`` counts them within ``total``.
        Every other row is a file, with its hashes, and its process wrote it.
        ``kind`` and ``origin`` are labels as the sandbox wrote them; it does
        not explain them, so a label alone shows nothing.

        ``offset`` and ``limit`` ask for one page (0 = every row); a page that
        stops short names the next offset.
        """
        return _views("sandbox_dropped_files", detonation, offset, limit)

    def _channels(
        name: str = "", offset: int = 0, limit: int = 0, detonation: str = ""
    ) -> dict[str, Any]:
        """List the platform channels, or read one of them by name.

        ``offset`` and ``limit`` ask for one page (0 = every row); a page that
        stops short names the next offset.
        """
        return _views("sandbox_channels", detonation, name, offset, limit)

    def _registry_ops(offset: int = 0, limit: int = 0, detonation: str = "") -> dict[str, Any]:
        """List the registry keys touched during the run, with what was done to each.

        By any process the sandbox recorded; ``pids`` names them where it did.

        ``offset`` and ``limit`` ask for one page (0 = every row); a page that
        stops short names the next offset.
        """
        return _views("sandbox_registry_ops", detonation, limit, offset)

    def _api_calls(
        process: str = "", name: str = "", offset: int = 0, limit: int = 0, detonation: str = ""
    ) -> dict[str, Any]:
        """List the API calls observed, by frequency, with each API's first call.

        ``process`` narrows to one pid or process name, ``name`` to APIs whose
        name contains the text. Rows carry what the sandbox recorded; ask
        api_capability what an API is used for.

        ``offset`` and ``limit`` ask for one page (0 = every row); a page that
        stops short names the next offset.
        """
        return _views("sandbox_api_calls", detonation, process or None, name or None, limit, offset)

    def _mutexes(offset: int = 0, limit: int = 0, detonation: str = "") -> dict[str, Any]:
        """List the named mutexes created or opened during the run.

        By any process the sandbox recorded; ``pids`` names them where it did.

        ``offset`` and ``limit`` ask for one page (0 = every row); a page that
        stops short names the next offset.
        """
        return _views("sandbox_mutexes", detonation, offset, limit)

    def _services_and_tasks(
        offset: int = 0, limit: int = 0, detonation: str = ""
    ) -> dict[str, Any]:
        """List services installed or started, scheduled tasks, and commands run.

        ``created_services`` names the listed services the run created and
        ``started_services`` those it started or a call was made to start; of
        one in neither the report does not say that it was created. ``tasks``
        holds every command that names schtasks, a query or a deletion too.
        ``offset`` and ``limit`` ask for one page (0 = every row); a page that
        stops short names the next offset.
        """
        return _views("sandbox_services_and_tasks", detonation, offset, limit)

    sizer = _answer_sizer(container)
    return [
        *(
            StructuredTool.from_function(
                func=_sized(func, sizer),
                name=name,
                description=f"{_paged(_described(func))}\n\n{_DETONATION_ARG}",
            )
            for func, name in zip(
                (
                    _report_section,
                    _processes,
                    _network,
                    _signatures,
                    _dropped_files,
                    _registry_ops,
                    _api_calls,
                    _mutexes,
                    _services_and_tasks,
                    _channels,
                ),
                _VIEW_READERS,
                strict=True,
            )
        ),
        items_tool(report, sizer, normalised_by, container=container),
        *_request_tools(container, agent),
    ]


def _request_tools(container: Any, agent: str | None = None) -> list[BaseTool]:
    """The ``request_detonation`` tool, where the job can carry ``agent``'s request out."""
    from malspark.providers.detonation_requests import offered, request_tool

    return [request_tool(container)] if offered(container, agent) else []


def _paged(description: str) -> str:
    """``description`` with the declared page of the indicator call in place of ``{page}``."""
    from malspark.schemas.signature_indicators import SIGNATURE_INDICATORS_PAGE

    return description.replace("{page}", str(SIGNATURE_INDICATORS_PAGE))


def _described(func: Any) -> str:
    """``func``'s docstring as a tool description, read as LangChain reads one it is not given."""
    import textwrap

    return textwrap.dedent(func.__doc__ or "").strip()


def normalised_by_of(container: Any) -> tuple[str, ...] | None:
    """``(provider, source_format, read_from)`` of the reader behind the job's report, if said."""
    value = getattr(container, "sandbox_normalised", None)
    if isinstance(value, tuple) and len(value) in (2, 3):
        return tuple(str(part) for part in value)
    return None


def items_tool(
    report: dict[str, Any] | None,
    sizer: Any = None,
    normalised_by: tuple[str, ...] | None = None,
    *,
    container: Any = None,
) -> BaseTool:
    """The ``sandbox_items`` tool, closed over one job's report and the reader that produced it.

    With ``container``, its ``detonation`` argument reads a later detonation's
    report from ``container.detonations``, its items' ids qualified by it.
    """
    from langchain_core.tools import StructuredTool

    from malspark.analysis.sandbox_sections import ITEMS_TOOL, Sections

    # The report read into sections once for the job, on the first call, and
    # held by this closure only: never cached across jobs. A later
    # detonation's, once each, by its name.
    held: list[Sections] = []
    later_held: dict[str, Sections] = {}

    def _sections() -> Sections | None:
        if report is None or _no_sandbox_ran(report):
            return None
        if not held:
            held.append(Sections(report, normalised_by))
        return held[0]

    def _items(
        section: str,
        pid: int | str | None = None,
        contains: str = "",
        signature: str = "",
        ids: list[str] | str | None = None,
        detonation: str = "",
    ) -> dict[str, Any]:
        """Read items of one section of the job's sandbox report, whole.

        ``section`` is one of ``processes``, ``api_calls``, ``files``,
        ``registry``, ``network``, ``signatures``, ``dropped``, ``mutexes``,
        ``commands``, ``services``, ``events``, ``apistats``, ``channels``,
        ``screenshots``, ``extracted`` (the configurations and payloads the
        sandbox extracted), ``resolved_apis``, ``alerts`` (an intrusion
        detection engine's) or ``procdumps``; the pack's sandbox section index
        gives each one's item count, or why the report does not carry it. Each item comes
        with its id (proc:<pid> for a process, <prefix>:<n> for the n-th item
        of any other section), the report list it came from and the report's
        own fields. ``pid`` (a number) keeps the items of that process id, in
        the sections whose rows name a process; ``contains``
        keeps the items one of whose text values contains the text (a path,
        key, host, URL or command line), case not counted; ``signature`` keeps
        the signature with that item id or name; ``ids`` keeps the items with
        those ids, a list or one text of ids separated by commas or spaces. The
        filters combine; with none, every item of the section
        is answered, and ``matched`` counts the items kept. A process's API
        calls are the api_calls items whose process is its id. A claim may
        cite an item by its id.
        """
        if not str(detonation or "").strip() or container is None:
            return sandbox_items(
                report, section, pid, contains, signature, ids, sections=_sections()
            )
        later, problem = selected(container, detonation)
        if problem:
            return {"error": problem, "tool": "sandbox"}
        if later is None:
            return sandbox_items(
                report, section, pid, contains, signature, ids, sections=_sections()
            )
        if later.name not in later_held:
            later_held[later.name] = Sections(later.report or {}, later.normalised_by, later.name)
        answer = sandbox_items(
            later.report, section, pid, contains, signature, ids, sections=later_held[later.name]
        )
        return {**later.stated(), **answer}

    description = _described(_items)
    if container is not None:
        description += (
            "\n\n" + _DETONATION_ARG + " A later detonation's item ids are qualified "
            "by it (d2/proc:<pid>, d2/net:<n>)."
        )
    return StructuredTool.from_function(
        func=_sized(_items, sizer, _ITEM_FILTERS), name=ITEMS_TOOL, description=description
    )


def _answer_room(sizer: Any) -> int | None:
    """How large an answer the model's copy holds whole now, or ``None`` with no guardrail.

    The size an answer is shortened to under the job's limit for this call
    (``output_shortening.shorten_target``): a view that keeps what it lists
    within it is never cut by the guardrail for what it lists beside its rows.
    """
    limit = _answer_limit(sizer)
    if limit is None:
        return None
    from malspark.agents.output_shortening import shorten_target

    return shorten_target(limit, _PAGING)


def _answer_limit(sizer: Any) -> int | None:
    """The characters of one answer that may reach the model now, or ``None`` with no guardrail."""
    limit = getattr(sizer, "answer_limit", None)
    return int(limit()) if callable(limit) else None


def _answer_sizer(container: Any) -> Any:
    """The job's answer guardrail (``ServerRegistry.answer_sizer``), or ``None`` without one."""
    get_registry = getattr(container, "get_server_registry", None)
    if not callable(get_registry):
        return None
    try:
        return get_registry().answer_sizer()
    except Exception as exc:  # noqa: BLE001 — a view answered unsized is still an answer
        logger.warning("sandbox tools: no answer guardrail for this job (%s).", exc)
        return None


# Beside registry rows whose ``pids`` the model's copy goes without, for the room.
READ_ROW_PIDS_KEY = "read_row_pids"
READ_ROW_PIDS_LEFT_OUT = (
    "left out for the room, and so is a null value, where a row only reads or opens "
    "a key; a smaller page (offset, limit) shows them"
)


def _without_read_pids(answer: Any) -> dict[str, Any] | None:
    """``answer`` without the ``pids`` of the registry rows that only read or open a key.

    :data:`READ_ROW_PIDS_KEY` says so; ``read_by`` still counts the rows of
    each process. A ``value`` of ``None`` on such a row goes too: that makes
    the room the key takes, so the key costs no row. ``None`` where no such
    row names a process.
    """
    rows = answer.get("registry") if isinstance(answer, dict) else None
    if not isinstance(rows, list):
        return None
    reads = [row.get("operation") not in _VALUE_OPERATIONS for row in rows]
    if not any(read and "pids" in row for read, row in zip(reads, rows, strict=True)):
        return None
    bare = [
        {key: held for key, held in row.items() if key != "pids" and (key, held) != ("value", None)}
        if read
        else row
        for read, row in zip(reads, rows, strict=True)
    ]
    return {**answer, "registry": bare, READ_ROW_PIDS_KEY: READ_ROW_PIDS_LEFT_OUT}


def _with_read_pids(shown: str, answer: dict[str, Any]) -> dict[str, Any] | None:
    """The model's copy ``shown`` as its entry holds it: its rows as ``answer`` gives them.

    A copy that was cut holds the first of the rows. ``None`` where it is no document.
    """
    from malspark.schemas.evidence import parse_structured

    copy = parse_structured(shown)
    if not isinstance(copy, dict) or not isinstance(copy.get("registry"), list):
        return None
    copy.pop(READ_ROW_PIDS_KEY, None)
    return {**copy, "registry": answer["registry"][: len(copy["registry"])]}


# The arguments every view pages by, named in the notice a shortened answer
# carries so the rows it left out are one call away.
_PAGING = ("offset", "limit")


def _sized(func: Any, sizer: Any, narrowing: tuple[str, ...] = _PAGING) -> Any:
    """``func``, its answer sent through the MCP toolkit's guardrail when there is one.

    The same sizing an MCP tool's answer gets: measured against the room the
    conversation has, shortened as a JSON document whose bookkeeping says what
    was left out, the budget charged. The recorder's notice then names the
    arguments in ``narrowing`` (``offset`` and ``limit`` for the paged views),
    so every row stays reachable. An answer whole but for its one sentence on
    the indicators (:data:`INDICATORS_STATEMENT_KEY`) is given without it, so
    that sentence never has a row cut. A registry answer over the limit is
    given without the ``pids`` of the rows that only read
    (:func:`_without_read_pids`), so they never have a row cut either; the
    call's entry keeps them (``note_entry_structure``).
    """
    import functools

    from malspark.agents.output_shortening import shorten_json_document
    from malspark.agents.tool_fence import view_room
    from malspark.core.safe_json import dumps
    from malspark.llm.context_window import note_answer_whole, note_entry_structure

    if sizer is None:
        return func

    @functools.wraps(func)
    def _answer(*args: Any, **kwargs: Any) -> Any:
        value = func(*args, **kwargs)
        text = dumps(value, default=str)
        limit = _answer_limit(sizer)
        if limit is not None and isinstance(value, dict) and INDICATORS_STATEMENT_KEY in value:
            rows = {k: v for k, v in value.items() if k != INDICATORS_STATEMENT_KEY}
            bare = dumps(rows, default=str)
            if len(text) + view_room(text) > limit >= len(bare) + view_room(bare):
                text = bare
        # Over the limit written without its whitespace too, which the guardrail tries first.
        if (
            limit is not None
            and 0 < limit < len(text) + view_room(text)
            and (less := _without_read_pids(value)) is not None
            and not shorten_json_document(text, 1, cap=limit).compacted
        ):
            shown = sizer._apply_output_guardrail(dumps(less, default=str), narrowing)
            note_answer_whole(text)
            note_entry_structure(_with_read_pids(shown, value))
            return shown
        return sizer._apply_output_guardrail(text, narrowing)

    return _answer
