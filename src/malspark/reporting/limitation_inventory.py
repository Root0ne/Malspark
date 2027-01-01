"""What the run could not do, measured once from the ledger: the limitations inventory.

Section 11 of the analyst report was one paragraph the report model wrote from
the run's recorded limitations and its open questions, and the platform's own
sentences after it each read a different record: the partial count read the
run summary's redone rows, which a stored run wrote before the one redo map
existed, so "4 of 158 tool calls failed and were not redone" stood beside a
ledger whose failed calls were all redone. Here the inventory is read once,
before the report's prose is written, and stored on the report
(``MalwareReport.limitation_inventory``):

* **Failed calls**: each call that ran and failed, with the later calls that
  redid it by the one redo map (``redone_calls.redo_map``), else each address a
  later call answered for (``limitation_facts.failed_calls``); and how many
  entries were trimmed to the budget, as the run's evidence bounds count them.
* **Code read**: in the answers read as code (what another answer holds the run
  cannot say), how many routines have listed code, how many routines they
  call have none (``agreement_facts.ledger_facts``), and the first of those on
  the path from a start the run's answers state, by the rank the analysts'
  unread-callees question uses (``callees_question.callees_to_read``), never by
  how many routines call one. Where the file's own function table states the
  program's own functions, how many of those have no listed code instead, how
  many are not listed whole, and the first by what the index ties to them
  (``agents.own_code``), as the run state says it.
* **Recorded limitations**: the tools the run could not offer with the reason
  it recorded, the tools the job's configuration withheld (the operator's
  choice), and every other limitation the run recorded, split by
  ``limitation_facts.recorded_reasons``: a reason recorded after the record
  was built is read in by the same split (:func:`with_reasons_as_recorded`).
* **Sandbox**: whether a sandbox recorded the sample, and the sections of the
  sandbox report's index (the entry of the declared kind ``sandbox_sections``):
  each one's item count, with how many more rows the platform moved out of it
  and to which channel, or whether the report lists it as unavailable from its
  sandbox or does not carry it; and each sandbox task the sandbox granted less
  analysis time than its submission asked, as the run's detonation record
  states both times (``run_summary.environment.detonations``, ``analysis_time``).
* **Capture**: the window and packet count of the capture an entry of the
  declared kind ``pcap`` read.
* **Tables not read**: each analyst's table that types addresses, names or URLs
  and that the words of its kind keep from being read as indicators, by its
  kind and how many such rows it has (``ledger_projection.typed_rows_not_kept``).
* **Open questions**: each one filed, with the listings of the routines it
  names; a question every routine of which has listed code is marked so, and
  "after it was filed" where each listing came after its analyst's last entry.
  The mark is a fact; whether the listing closes the question is the model's.

Every reader prints or shows what the record holds from the fixed templates of
:func:`inventory_rows`, a row citing the entries it rests on where it has any:
counts, entry ids, addresses, tool names, the sandbox's own section names,
durations and the reasons the run recorded. A printed line names an open
question's reason by its label (``isr_models.OPEN_QUESTION_REASON_LABELS``);
what a model is shown keeps the code. No row says what a routine does, why a
call failed or whether a question is answered, and no row edits a sentence a
model wrote.
Built in one pass over the ledger and the report, plus the readings it reuses.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from malspark.reporting.models import (
    InventoryCall,
    InventoryCapture,
    InventoryQuestion,
    InventorySection,
    InventoryShortAnalysis,
    InventoryStep,
    InventoryTable,
    InventoryTool,
    LimitationInventory,
    MalwareReport,
)

logger = logging.getLogger(__name__)

__all__ = [
    "LIST_LABEL",
    "InventoryRow",
    "build_inventory",
    "failed_counts",
    "inventory_rows",
    "printed_rows",
    "question_lines",
    "reason_label",
    "redone_rows",
    "with_reasons_as_recorded",
]

# The label the analyst report's section 11 prints its list under.
LIST_LABEL = "What the run could not do (measured):"
# The declared kinds the sandbox and the capture rows are read by.
CAPTURE_KIND = "pcap"
# How many failed calls a printed row names; the rest are counted.
_CALLS_NAMED = 3
# How many reasons for a step not run, and how many steps of each, section 11 names; the
# bundle names every one.
STEPS_NAMED = 3
# How many unread callees on the start path a row names.
_FIRST_UNREAD = 2
# How many marked questions the agreement round's row names by address.
_MARKS_NAMED = 12

# The parts of the inventory, in the order the rows are written.
FAILED = "failed"
REDONE = "redone"
NOT_RUN = "not_run"
CODE = "code"
RECORDED = "recorded"
WITHHELD = "withheld"
RECORDED_EACH = "recorded_each"
SANDBOX_HELD = "sandbox_held"
SANDBOX = "sandbox"
CAPTURE = "capture"
TABLES = "tables"
QUESTIONS = "questions"
MARKS = "marks"
CLAIMS = "claims"


@dataclass(frozen=True)
class InventoryRow:
    """One row of the inventory: its part, its text, the entries it cites, and whether the
    analyst report's section 11 prints it (it states a limit) or only the bundle does."""

    part: str
    text: str
    cites: tuple[str, ...] = ()
    printed: bool = False


def _plain_quote(text: str) -> str:
    """A reason the run recorded, as a printed row quotes it."""
    return f'"{" ".join(str(text).split())}"'


def _joined(names: Sequence[str]) -> str:
    """``a``, ``a and b``, ``a, b and c``."""
    names = list(names)
    if len(names) <= 1:
        return "".join(names)
    return f"{', '.join(names[:-1])} and {names[-1]}"


def _plural(count: int, one: str, many: str) -> str:
    return one if count == 1 else many


def _number(value: int) -> str:
    return f"{value:,}"


def trimmed_entries(trimmed: int, entries: int, *, grouped: bool = True) -> str:
    """ "N of M ledger entries was (were) trimmed": the one writer of that count, on every
    surface that prints it, its verb agreeing with ``trimmed``; its numbers with a
    thousands separator where ``grouped`` (section 11), as written where not (the
    partial-evidence sentence)."""
    number = _number if grouped else str
    return (
        f"{number(trimmed)} of {number(entries)} ledger entries "
        f"{_plural(trimmed, 'was', 'were')} trimmed"
    )


def failed_calls_said(
    failed: int,
    entries: int,
    *,
    not_redone: bool = False,
    calls_named: bool = True,
    entries_grouped: bool = False,
) -> str:
    """ "N of M tool calls failed", and "and was (were) not redone" where ``not_redone``:
    the one writer of the count of failed calls a line of the report states, its verb
    agreeing with ``failed``. Section 11's row names the calls before the count
    ("N of M failed", ``calls_named=False``) and writes M with a thousands separator
    (``entries_grouped``); the partial-evidence sentence writes both as they are."""
    total = _number(entries) if entries_grouped else str(entries)
    return f"{failed} of {total}{' tool calls' if calls_named else ''} failed" + (
        f" and {_plural(failed, 'was', 'were')} not redone" if not_redone else ""
    )


def _stated(addresses: Iterable[int]) -> str:
    """Addresses as the function index states them, so that the report's table of the program's
    own functions, the run state and this row name a function alike."""
    return ", ".join(hex(address) for address in addresses)


def _hexes(addresses: Iterable[int], bases: Sequence[int]) -> str:
    """Addresses by their offsets where the one image base read makes them offsets, else as
    written, as the agreement round's facts spell them."""
    addresses = list(addresses)
    if len(bases) == 1 and all(a >= bases[0] for a in addresses):
        return f"{_plural(len(addresses), 'offset', 'offsets')} " + ", ".join(
            hex(a - bases[0]) for a in addresses
        )
    return ", ".join(hex(a) for a in addresses)


# -- building the record ------------------------------------------------------


def build_inventory(report: MalwareReport, entries: Iterable[Any]) -> LimitationInventory:
    """The inventory of ``report``'s run, read off its ledger ``entries`` and the report
    as built (its recorded limitations, its open questions table, its sandbox blocks)."""
    from malspark.agents.function_map import one_spelling
    from malspark.agents.own_code import own_code_of_ledger
    from malspark.reporting.agreement_facts import ledger_facts
    from malspark.reporting.evidence_bundles import sandbox_recorded
    from malspark.reporting.limitation_facts import limitation_facts

    entries = list(entries)
    evidence = (getattr(report, "run_summary", None) or {}).get("evidence") or {}
    found = ledger_facts(entries)
    bases = tuple(found.image_bases)
    read = limitation_facts(report, entries, found.answered, bases, found.redone)
    unread = {one_spelling(callee.address, bases) for callee in found.unread}
    code = own_code_of_ledger(entries)
    own_unread = [function.address for function in code.unread()]
    own_in_part = [function.address for function in code.read_in_part()]
    # A routine of the program's own code is listed whole, not whole or not at all by one reading.
    of = (
        {routine.address: code.start_of(routine.address) for routine in found.listed}
        if code
        else {}
    )
    listed = {
        routine.address: list(routine.listed_in)
        for routine in found.listed
        if of.get(routine.address) not in own_unread
    }
    # A question about a routine is not answered by a part of its code.
    in_part = {
        routine.address
        for routine in found.listed
        if routine.address in listed and (routine.in_part or of.get(routine.address) in own_in_part)
    }
    whole = {address: ids for address, ids in listed.items() if address not in in_part}
    return LimitationInventory(
        entries=len(entries),
        trimmed=_count(evidence.get("trimmed")) or 0,
        image_bases=list(bases),
        failed=[
            InventoryCall(
                entry=call.entry,
                tool=call.tool,
                error=call.error,
                asked=list(call.asked),
                answered=list(call.answered),
                redone_by=list(call.redone_by),
            )
            for call in read.failed
        ],
        steps_not_run=[
            InventoryStep(entry=step.entry, tool=step.tool, reason=step.reason)
            for step in read.steps_not_run
        ],
        listed=len(listed),
        listed_in_part=len(in_part),
        unread=len(unread),
        # Where a part of the program's own code is unread, the row names that instead.
        unread_first=[]
        if own_unread or own_in_part
        else _first_on_the_start_path(entries, unread, bases),
        own_stated=len(code.functions),
        own_unread=len(own_unread),
        own_unread_first=own_unread[:_FIRST_UNREAD],
        own_in_part=len(own_in_part),
        own_in_part_first=own_in_part[:_FIRST_UNREAD],
        **_reasons(report),
        sandbox_observed=sandbox_recorded(report),
        **_sandbox_index(entries),
        capture=_capture(entries),
        questions=_questions(read.questions, whole, entries, listed),
        short_analyses=_short_analyses(report),
        tables_not_read=_tables_not_read(report),
    )


def _tables_not_read(report: MalwareReport) -> list[InventoryTable]:
    """Each analyst's table that types network values the words of its kind keep unread."""
    from malspark.reporting.ledger_projection import typed_rows_not_kept
    from malspark.reporting.ledger_report import artifact_sections, listed_headings, listed_rows

    out: list[InventoryTable] = []
    for kind, section in artifact_sections(getattr(report, "sections", None)):
        rows = [row for _analyst, _cited, row in listed_rows(section)]
        count = typed_rows_not_kept(kind, rows, listed_headings(section))
        if count:
            out.append(InventoryTable(kind=kind, rows=count))
    return out


def _reasons(report: MalwareReport) -> dict[str, Any]:
    """The record's parts read off the report's recorded reasons, by the one split."""
    from malspark.reporting.limitation_facts import recorded_reasons

    not_run, withheld, recorded = recorded_reasons(report)
    return {
        "not_offered": [InventoryTool(tool=t.tool, reason=t.reason) for t in not_run],
        "withheld": withheld,
        "recorded": list(recorded),
    }


def with_reasons_as_recorded(report: MalwareReport) -> None:
    """Read the parts of ``report``'s inventory that come from its recorded reasons again, by
    the split that built them: a reason recorded after the record was built (a section the
    composer left out, a question the round could not ask) is counted as the others are."""
    inventory = report.limitation_inventory
    if inventory is not None:
        report.limitation_inventory = inventory.model_copy(update=_reasons(report))


def _first_on_the_start_path(
    entries: Sequence[Any], unread: set[int], bases: Sequence[int]
) -> list[int]:
    """The first unread callees on the path from a start the run's answers state, as the
    analysts' unread-callees question ranks them; none where no answer states a start."""
    if not unread:
        return []
    from malspark.agents.callees_question import STARTS_STATED, callees_to_read
    from malspark.agents.function_map import one_spelling
    from malspark.pipeline.triage_pack import pack_entries

    try:
        # No claim is read: the starts are the ones the answers state.
        found = callees_to_read((), entries, pack_entries(entries), heads=False)
    except Exception as exc:  # noqa: BLE001 — the count stands without the rank
        logger.warning("limitation inventory: the start path was not read (%s).", exc)
        return []
    if found.starts != STARTS_STATED:
        return []
    first: list[int] = []
    for callee in found.ranked:
        address = one_spelling(callee.address, bases)
        if callee.on_path and address in unread and address not in first:
            first.append(address)
        if len(first) == _FIRST_UNREAD:
            break
    return first


def _sandbox_index(entries: Sequence[Any]) -> dict[str, Any]:
    """The sandbox report's index entry (declared kind ``sandbox_sections``) and its sections."""
    from malspark.analysis.sandbox_sections import index_entry, listed_unavailable
    from malspark.schemas.sandbox_document import MOVED_KEY
    from malspark.schemas.sandbox_report import MEMORY_REGIONS_KEY, PLATFORM_FILES_KEY

    entry = index_entry(entries)
    if entry is None:
        return {"sandbox_entry": "", "sandbox_sections": []}
    sections = getattr(entry, "structured", None) or {}
    out: list[InventorySection] = []
    for name, row in (sections.get("sections") or {}).items():
        if not isinstance(row, Mapping):
            continue
        if "no" in row:
            out.append(
                InventorySection(name=str(name), unavailable=listed_unavailable(str(row["no"])))
            )
        elif isinstance(row.get("items"), int):
            held = row.get(MOVED_KEY)
            moved = {
                str(channel): count
                for channel, count in (held.items() if isinstance(held, Mapping) else ())
                if isinstance(count, int) and count > 0
            }
            out.append(
                InventorySection(
                    name=str(name),
                    items=int(row["items"]),
                    moved=moved,
                    regions=_count(row.get(MEMORY_REGIONS_KEY)) or 0,
                    launcher=_count(row.get(PLATFORM_FILES_KEY)) or 0,
                )
            )
    return {"sandbox_entry": str(getattr(entry, "id", "") or ""), "sandbox_sections": out}


def _short_analyses(report: MalwareReport) -> list[InventoryShortAnalysis]:
    """Each sandbox task the detonation record states was granted less time than was asked;
    none where a time is not stated (``core.report_formats.seconds_stated``), where the row
    names no detonation or the task no name, and none for a record stored before it stated
    them."""
    from malspark.core.report_formats import seconds_stated

    summary = getattr(report, "run_summary", None) or {}
    environment = summary.get("environment") if isinstance(summary, Mapping) else None
    rows = environment.get("detonations") if isinstance(environment, Mapping) else None
    out: list[InventoryShortAnalysis] = []
    for row in rows if isinstance(rows, list) else ():
        times = row.get("analysis_time") if isinstance(row, Mapping) else None
        detonation = _stated_name(row.get("detonation")) if isinstance(row, Mapping) else ""
        for task in times if isinstance(times, list) and detonation else ():
            if not isinstance(task, Mapping) or not _stated_name(task.get("task")):
                continue
            asked = seconds_stated(task.get("requested_seconds"))
            given = seconds_stated(task.get("granted_seconds"))
            if asked is None or given is None or given >= asked:
                continue
            out.append(
                InventoryShortAnalysis(
                    detonation=detonation,
                    task=_stated_name(task.get("task")),
                    requested_seconds=asked,
                    granted_seconds=given,
                )
            )
    return out


def _stated_name(value: Any) -> str:
    """A name a stored record states: a text that is neither empty nor ``"not reported"``."""
    from malspark.tools.capabilities import NOT_REPORTED

    return value if isinstance(value, str) and value and value != NOT_REPORTED else ""


def _count(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _capture(entries: Sequence[Any]) -> InventoryCapture | None:
    """The first capture an entry of the declared kind ``pcap`` timed, one whose every packet
    was read before one read in part: a duration covers the packets read."""
    from malspark.reporting.tool_kinds import kind_of

    in_part: InventoryCapture | None = None
    for entry in entries:
        if not getattr(entry, "ok", True) or kind_of(entry) != CAPTURE_KIND:
            continue
        held = getattr(entry, "structured", None)
        if not isinstance(held, Mapping):
            continue
        duration = held.get("duration_s")
        if not isinstance(duration, int | float) or isinstance(duration, bool):
            continue
        capture = InventoryCapture(
            entry=str(getattr(entry, "id", "") or ""),
            duration_s=float(duration),
            packets=_count(held.get("packets_in_capture")),
            packets_read=_count(held.get("packets_read")),
        )
        if not _read_in_part(capture):
            return capture
        in_part = in_part or capture
    return in_part


def _read_in_part(capture: InventoryCapture) -> bool:
    """Whether the entry read fewer packets than its capture holds."""
    return (
        capture.packets is not None
        and capture.packets_read is not None
        and capture.packets_read < capture.packets
    )


def _questions(
    questions: Sequence[Any],
    listed: Mapping[int, list[str]],
    entries: Sequence[Any],
    held: Mapping[int, list[str]],
) -> list[InventoryQuestion]:
    """Each open question with the listings of the routines it names, whether each came
    after the last entry of the analyst that filed it, and the functions calling one it names
    whose code the run holds (``held``, a part of a function's code among it)."""
    from malspark.analysis.program_map import program_map

    callers = program_map(entries).callers if questions else {}
    at_of = {str(getattr(e, "id", "") or ""): at for at, e in enumerate(entries)}
    last: dict[str, int] = {}
    for at, entry in enumerate(entries):
        agent = str(getattr(entry, "agent", "") or "")
        if agent:
            last[agent] = at
    out: list[InventoryQuestion] = []
    for question in questions:
        found = [(a, listed[a]) for a in question.addresses if a in listed]
        filed = last.get(question.agent)
        after = (
            bool(found)
            and len(found) == len(question.addresses)
            and filed is not None
            and all(any(at_of.get(i, -1) > filed for i in ids) for _a, ids in found)
        )
        out.append(
            InventoryQuestion(
                agent=question.agent,
                question=question.question,
                reason=question.reason,
                cites=list(question.cites),
                addresses=list(question.addresses),
                listed=[(a, list(ids)) for a, ids in found],
                listed_after=after,
                callers=[
                    (caller, list(held[caller]))
                    for caller in dict.fromkeys(
                        c for a in question.addresses for c in callers.get(a, ())
                    )
                    if caller in held and caller not in question.addresses
                ],
            )
        )
    return out


# -- what the readers read ------------------------------------------------------


def failed_counts(inv: LimitationInventory) -> tuple[int, int]:
    """The failed calls, and how many of them a later call redid."""
    return len(inv.failed), sum(1 for call in inv.failed if call.redone_by)


def redone_rows(inv: LimitationInventory) -> list[dict[str, Any]]:
    """The failed calls a later call redid, in the run summary's ``evidence.redone`` shape."""
    return [
        {"entry_id": call.entry, "tool": call.tool, "answered_by": list(call.redone_by)}
        for call in inv.failed
        if call.redone_by
    ]


def _call(
    call: InventoryCall,
    bases: Sequence[int],
    name: Callable[[str], str],
    entry: Callable[[str], str] = str,
) -> str:
    """A failed call as a row names it: its tool, the addresses it asked for, its entry."""
    asked = f" for {_hexes(call.asked, bases)}" if call.asked else ""
    later = ", ".join(dict.fromkeys(entry(held) for _address, held in call.answered))
    if later:
        return (
            f"{name(call.tool)}{asked} ({entry(call.entry)}; a later call for the same address: "
            f"{later})"
        )
    return f"{name(call.tool)}{asked} ({entry(call.entry)})"


def _failed_rows(
    inv: LimitationInventory, name: Callable[[str], str], entry: Callable[[str], str] = str
) -> list[InventoryRow]:
    left = [call for call in inv.failed if not call.redone_by]
    redone = [call for call in inv.failed if call.redone_by]
    out: list[InventoryRow] = []
    # Entries trimmed to the budget are a limit of the evidence too: the row prints for them.
    trimmed = f"{trimmed_entries(inv.trimmed, inv.entries)} to the budget." if inv.trimmed else ""
    if not left and trimmed:
        out.append(InventoryRow(FAILED, f"Tool calls: {trimmed}", printed=True))
    if left:
        named = "; ".join(_call(call, inv.image_bases, name, entry) for call in left[:_CALLS_NAMED])
        more = len(left) - _CALLS_NAMED
        text = (
            "Tool calls: "
            + failed_calls_said(
                len(left),
                inv.entries,
                not_redone=True,
                calls_named=False,
                entries_grouped=True,
            )
            + f": {named}"
            + (f"; and {more} more, listed in the bundle" if more > 0 else "")
            + (
                f". {len(redone)} other failed {_plural(len(redone), 'call was', 'calls were')} "
                "redone by a later call asking the same question"
                if redone
                else ""
            )
            + "."
            + (f" {trimmed}" if trimmed else "")
        )
        cites = [i for call in left for i in (call.entry, *(e for _a, e in call.answered))]
        out.append(InventoryRow(FAILED, text, tuple(dict.fromkeys(cites)), printed=True))
    if redone:
        pairs = "; ".join(
            f"{name(call.tool)}"
            + (f" for {_hexes(call.asked, inv.image_bases)}" if call.asked else "")
            + f" ({entry(call.entry)}) by {', '.join(map(entry, call.redone_by))}"
            for call in redone
        )
        text = (
            f"Tool calls redone: {len(redone)} of {_number(inv.entries)} failed and "
            f"{_plural(len(redone), 'was', 'were')} redone by a later call asking the same "
            f"question: {pairs}."
        )
        cites = [i for call in redone for i in (call.entry, *call.redone_by)]
        out.append(InventoryRow(REDONE, text, tuple(dict.fromkeys(cites))))
    return out


def _not_run_rows(
    inv: LimitationInventory,
    quote: Callable[[str], str],
    name: Callable[[str], str],
    entry: Callable[[str], str],
    most: int | None = None,
) -> list[InventoryRow]:
    """The steps the run made no call for, by the reason each gives: no failed call is one.

    ``most`` names that many reasons, and that many steps of each, and counts the rest;
    ``None`` names every one.
    """
    by_reason: dict[str, list[InventoryStep]] = {}
    for step in inv.steps_not_run:
        by_reason.setdefault(step.reason, []).append(step)
    if not by_reason:
        return []
    shown = list(by_reason.items())[:most]
    named = []
    for reason, steps in shown:
        more = len(steps) - len(steps[:most])
        named.append(
            ", ".join(f"{name(step.tool)} ({entry(step.entry)})" for step in steps[:most])
            + (f" and {_number(more)} more, listed in the bundle" if more else "")
            + f": {quote(reason)}"
        )
    left = len(inv.steps_not_run) - sum(len(steps) for _reason, steps in shown)
    return [
        InventoryRow(
            NOT_RUN,
            f"Steps not run, each with the reason recorded: {'; '.join(named)}"
            + (f"; and {_number(left)} more, listed in the bundle" if left else "")
            + ".",
            tuple(step.entry for step in inv.steps_not_run),
            printed=True,
        )
    ]


def _own_code_row(inv: LimitationInventory, listed: str) -> InventoryRow:
    """The code row where the file's own table states the program's own functions: how many of
    them have no listed code and how many are not listed whole, each counted once, as the
    run state says it, in place of the routines called."""
    of = f"of the {_number(inv.own_stated)} functions of the program's own code"
    unread, in_part = inv.own_unread, inv.own_in_part
    if not unread and not in_part:
        return InventoryRow(CODE, f"{listed}; none {of} is without one.")
    partly = f"{_plural(in_part, 'is', 'are')} not listed whole"
    if unread:
        text = (
            f"{_number(unread)} {of} {_plural(unread, 'has', 'have')} none, first by what they "
            f"hold: {_stated(inv.own_unread_first)}"
        ) + (f"; {_number(in_part)} more {partly}" if in_part else "")
    else:
        text = (
            f"{_number(in_part)} {of} {partly}, first by what they hold: "
            f"{_stated(inv.own_in_part_first)}"
        )
    return InventoryRow(CODE, f"{listed}; {text}.", printed=True)


def _code_row(inv: LimitationInventory) -> list[InventoryRow]:
    if not inv.listed and not inv.unread and not inv.own_unread and not inv.own_in_part:
        return []
    # One not listed whole may have no code in its entry: it is not said to have any.
    whole, in_part = inv.listed - inv.listed_in_part, inv.listed_in_part
    listed = (
        f"Code read: in the answers read as code, {_number(whole)} "
        f"{_plural(whole, 'routine has', 'routines have')} listed code"
        + (
            f", {_number(in_part)} more {_plural(in_part, 'is', 'are')} not listed whole"
            if in_part
            else ""
        )
    )
    if inv.own_stated and (inv.own_unread or inv.own_in_part or not inv.unread):
        return [_own_code_row(inv, listed)]
    if not inv.unread:
        text = f"{listed}; no routine they call is without one."
    else:
        text = (
            f"{listed}; {_number(inv.unread)} {_plural(inv.unread, 'routine', 'routines')} they "
            f"call {_plural(inv.unread, 'has', 'have')} none"
            + (
                f", first on the start path: {_hexes(inv.unread_first, inv.image_bases)}"
                if inv.unread_first
                else ""
            )
            + "."
        )
    return [InventoryRow(CODE, text, printed=inv.unread > 0)]


def _recorded_rows(
    inv: LimitationInventory, quote: Callable[[str], str], name: Callable[[str], str]
) -> list[InventoryRow]:
    out: list[InventoryRow] = []
    said: list[str] = []
    if inv.not_offered:
        by_reason: dict[str, list[str]] = {}
        for tool in inv.not_offered:
            by_reason.setdefault(tool.reason, []).append(name(tool.tool))
        said.append(
            "Tools the run could not offer: "
            + "; ".join(
                f"{', '.join(dict.fromkeys(tools))} ({quote(reason)})"
                for reason, tools in by_reason.items()
            )
        )
    count = len(inv.recorded)
    if count:
        said.append(
            f"{count} other {_plural(count, 'limitation', 'limitations')} the run recorded, "
            f"with {_plural(count, 'its', 'their')} reason and remedy in the bundle"
        )
    if said:
        out.append(InventoryRow(RECORDED, ". ".join(said) + ".", printed=True))
    if inv.withheld:
        out.append(
            InventoryRow(
                WITHHELD,
                f"Tools withheld: {inv.withheld} {_plural(inv.withheld, 'tool', 'tools')} a "
                "server offers, withheld from the agents by the job's configuration (the "
                "operator's choice, listed in the bundle).",
            )
        )
    out.extend(
        InventoryRow(RECORDED_EACH, f"Limitation the run recorded: {quote(reason)}.")
        for reason in inv.recorded
    )
    return out


def _kinds_counted(section: InventorySection) -> str:
    """A section's items by kind ("1 file, 5 memory regions"), or their number alone where
    the index names no other kind than a row of the section."""
    items = section.items or 0
    files = items - section.regions - section.launcher
    if not (section.regions or section.launcher) or files < 0:
        return _number(items)
    said = [f"{_number(files)} {_plural(files, 'file', 'files')}"]
    if section.regions:
        said.append(
            f"{_number(section.regions)} "
            f"{_plural(section.regions, 'memory region', 'memory regions')}"
        )
    if section.launcher:
        said.append(
            f"{_number(section.launcher)} more {_plural(section.launcher, 'row', 'rows')} left by "
            "the platform's own launcher"
        )
    return ", ".join(said)


def _held_count(section: InventorySection, name: Callable[[str], str]) -> str:
    """A section's item count, files and memory regions apart where the index tells them
    apart, then the rows the platform moved out of it, by channel."""
    return _kinds_counted(section) + "".join(
        f"; {_number(count)} more moved to the channel {name(channel)}"
        for channel, count in section.moved.items()
    )


def _sandbox_rows(
    inv: LimitationInventory, name: Callable[[str], str], written: Callable[[str], str] = str
) -> list[InventoryRow]:
    out: list[InventoryRow] = []
    entry = inv.sandbox_entry
    held = [s for s in inv.sandbox_sections if s.items is not None]
    if entry and held:
        out.append(
            InventoryRow(
                SANDBOX_HELD,
                f"Sandbox report [{written(entry)}]: holds "
                + ", ".join(f"{name(s.name)} ({_held_count(s, name)})" for s in held)
                + ".",
                (entry,),
            )
        )
    unavailable = [name(s.name) for s in inv.sandbox_sections if s.items is None and s.unavailable]
    absent = [name(s.name) for s in inv.sandbox_sections if s.items is None and not s.unavailable]
    said: list[str] = []
    if not inv.sandbox_observed:
        said.append("no sandbox observation of the sample is recorded in this run")
    if entry and unavailable:
        said.append(
            f"{_joined(unavailable)} {_plural(len(unavailable), 'is', 'are')} unavailable from "
            "the sandbox"
        )
    if entry and absent:
        said.append(
            f"{_joined(absent)} {_plural(len(absent), 'is', 'are')} not in the sandbox report "
            "as read"
        )
    said.extend(_short_clauses(inv, name))
    if said:
        head = (
            f"Sandbox report [{written(entry)}]" if entry and (unavailable or absent) else "Sandbox"
        )
        out.append(
            InventoryRow(SANDBOX, f"{head}: {'; '.join(said)}.", (entry,) if entry else (), True)
        )
    return out


def _short_clauses(inv: LimitationInventory, name: Callable[[str], str]) -> list[str]:
    """The sandbox tasks granted less time than asked, folded per detonation and pair of
    times, at most ``STATED_ENTRIES`` named in each:
    ``d1's tasks a and b were given 150 s, not the 600 s asked``."""
    from malspark.analysis.run_environment import STATED_ENTRIES

    folded: dict[tuple[str, int | float, int | float], dict[str, None]] = {}
    for short in inv.short_analyses:
        key = (short.detonation, short.granted_seconds, short.requested_seconds)
        folded.setdefault(key, {})[name(short.task)] = None
    out: list[str] = []
    for (detonation, given, asked), named in folded.items():
        tasks = list(named)
        listed = tasks[:STATED_ENTRIES]
        if len(tasks) > len(listed):
            listed.append(f"{_number(len(tasks) - len(listed))} more")
        given_said, asked_said = _two_times(given, asked)
        out.append(
            f"{name(detonation)}'s {_plural(len(tasks), 'task', 'tasks')} {_joined(listed)} "
            f"{_plural(len(tasks), 'was', 'were')} given {given_said} s, "
            f"not the {asked_said} s asked"
        )
    return out


def _two_times(first: int | float, second: int | float) -> tuple[str, str]:
    """Two times as a clause prints them, never alike where they differ: each as stated, a
    whole number whole, else to three decimals with trailing zeros dropped, and to as many
    more as it takes where three would print two different numbers the same. Plain
    decimals, never scientific notation; a time is at least a thousandth of a second
    (``core.report_formats.seconds_stated``), so none prints as 0."""
    for decimals in range(3, _FULL_DECIMALS):
        said = (_time_said(first, decimals), _time_said(second, decimals))
        if said[0] != said[1] or first == second:
            return said
    return _time_said(first, None), _time_said(second, None)


# Past this many decimals two different times are printed as stated in full.
_FULL_DECIMALS = 18


def _time_said(value: int | float, decimals: int | None) -> str:
    """``value`` whole where it is whole, else to ``decimals`` places (``None``: in full, as
    the shortest text that reads back as the same number), trailing zeros dropped. Rounded
    as written, a half up (149.0005 to three places is 149.001)."""
    if float(value).is_integer():
        return _number(int(value))
    exact = Decimal(repr(value))
    if decimals is not None:
        exact = exact.quantize(Decimal(1).scaleb(-decimals), rounding=ROUND_HALF_UP)
    text = f"{exact:,f}"
    return text.rstrip("0").rstrip(".") if "." in text else text


def _capture_row(inv: LimitationInventory, entry: Callable[[str], str] = str) -> list[InventoryRow]:
    capture = inv.capture
    if capture is None:
        return []
    packets = ""
    if capture.packets is not None:
        packets = f"{_number(capture.packets)} {_plural(capture.packets, 'packet', 'packets')}"
        if capture.packets_read is not None and capture.packets_read != capture.packets:
            packets += f", {_number(capture.packets_read)} read"
        packets = f" ({packets})"
    if _read_in_part(capture):
        # A packet not read was captured: nothing is said of what the capture missed.
        return [
            InventoryRow(
                CAPTURE,
                f"The packets read of packet capture [{entry(capture.entry)}] cover "
                f"{capture.duration_s:.1f} s{packets}; the others were captured and not read.",
                (capture.entry,),
                printed=True,
            )
        ]
    return [
        InventoryRow(
            CAPTURE,
            f"Packet capture [{entry(capture.entry)}] covers {capture.duration_s:.1f} s{packets}; "
            "traffic outside that window was not captured.",
            (capture.entry,),
            printed=True,
        )
    ]


def _tables_row(inv: LimitationInventory, name: Callable[[str], str]) -> list[InventoryRow]:
    if not inv.tables_not_read:
        return []
    listed = ", ".join(
        f"{name(table.kind)} ({table.rows} {_plural(table.rows, 'row', 'rows')})"
        for table in inv.tables_not_read
    )
    return [
        InventoryRow(
            TABLES,
            "Analysts' tables of addresses, names or URLs not read as indicators, by the words "
            f"of their kind: {listed}.",
            printed=True,
        )
    ]


def reason_label(reason: str) -> str:
    """An open question's reason as a printed line names it: its declared label, and a
    word outside the declared reasons the label of ``other``, never its code."""
    from malspark.schemas.isr_models import OPEN_QUESTION_REASON_LABELS

    return OPEN_QUESTION_REASON_LABELS.get(reason, OPEN_QUESTION_REASON_LABELS["other"])


def _question_rows(
    inv: LimitationInventory, reason_as: Callable[[str], str], entry: Callable[[str], str] = str
) -> list[InventoryRow]:
    questions = inv.questions
    if not questions:
        return []
    # Counted as each reason is written, so reasons written alike are one item (an
    # undeclared word under the label of "other", beside the declared "other"), ordered by
    # count, then by the smallest code counted under it.
    by_reason: dict[str, tuple[int, str]] = {}
    for question in questions:
        written = reason_as(question.reason)
        n, first = by_reason.get(written, (0, question.reason))
        by_reason[written] = (n + 1, min(first, question.reason))
    reasons = ", ".join(
        f"{written}: {n}"
        for written, (n, _first) in sorted(by_reason.items(), key=lambda kv: (-kv[1][0], kv[1][1]))
    )
    marked = [q for q in questions if q.all_listed]
    after = sum(1 for q in marked if q.listed_after)
    text = (
        f"Open questions: {len(questions)} filed ({reasons})"
        + (
            f"; {len(marked)} {_plural(len(marked), 'names', 'name')} only routines that have "
            "listed code"
            + (f", {after} of them listed after the question was filed" if after else "")
            if marked
            else ""
        )
        + ". All are in the bundle."
    )
    out = [InventoryRow(QUESTIONS, text, printed=True)]
    if marked:
        shown: dict[int, tuple[list[str], bool]] = {}
        for question in marked:
            for address, ids in question.listed:
                held_ids, was_after = shown.get(address, ([], False))
                shown[address] = (
                    list(dict.fromkeys([*held_ids, *ids])),
                    was_after or question.listed_after,
                )
        named = list(shown.items())[:_MARKS_NAMED]
        more = len(shown) - len(named)
        out.append(
            InventoryRow(
                MARKS,
                f"Open questions naming only routines that have listed code: {len(marked)}; "
                "the routines: "
                + "; ".join(
                    f"{_hexes([address], inv.image_bases)} in {', '.join(map(entry, ids))}"
                    + (" (after it was filed)" if was else "")
                    for address, (ids, was) in named
                )
                + (f"; and {more} more" if more > 0 else "")
                + ".",
                tuple(dict.fromkeys(i for _a, (ids, _w) in named for i in ids)),
            )
        )
    return out


# What is said of the claims a report does not discuss.
NOT_DISCUSSED = "not discussed in this report"


def undiscussed_sentence(claims: int, counted: int = 0, said_as: str = NOT_DISCUSSED) -> str:
    """How many analyst claims in force the report does not discuss, and where each stands whole.

    ``counted`` of them the bundle counts without printing
    (``claim_coverage.undiscussed_counted``); the JSON report holds every one. ``said_as``
    is what is said of them: a report that leaves parts to the bundle names both.
    """
    head = (
        f"{claims} analyst {_plural(claims, 'claim', 'claims')} in force "
        f"{_plural(claims, 'is', 'are')} {said_as}"
    )
    printed = claims - counted
    if not counted:
        return f"{head} and {_plural(claims, 'is', 'are')} printed whole in the bundle."
    if printed <= 0:
        return f"{head}; the JSON report holds {_plural(claims, 'it', 'each')} whole."
    return f"{head}; the bundle prints {printed} of them whole, the JSON report all."


def inventory_rows(
    inv: LimitationInventory,
    *,
    quote: Callable[[str], str] = _plain_quote,
    name: Callable[[str], str] = str,
    reason_as: Callable[[str], str] = str,
    entry: Callable[[str], str] = str,
    claims_not_discussed: int | None = None,
    claims_counted: int = 0,
    steps_named: int | None = None,
    undiscussed_as: str = NOT_DISCUSSED,
) -> list[InventoryRow]:
    """Every row of the inventory, in a fixed order, each from its fixed template.

    ``quote`` writes a reason the run recorded (a tool's or a server's words), ``name`` a
    tool's name or a sandbox section's (recorded words), ``reason_as`` an open question's
    reason (its code, or :func:`reason_label` on a printed line), ``entry`` a ledger entry
    the row names (as recorded, unless a renderer writes it by its own rule);
    ``claims_not_discussed``, the count of analyst claims in force the report's body
    neither cites nor discusses, adds the row saying so (read after the body is
    written, so only the renderers know it). ``steps_named`` bounds the row of the steps
    not run, as section 11 prints it (:data:`STEPS_NAMED`); by default it names each.
    """
    rows = [
        *_failed_rows(inv, name, entry),
        *_not_run_rows(inv, quote, name, entry, steps_named),
        *_code_row(inv),
        *_recorded_rows(inv, quote, name),
        *_sandbox_rows(inv, name, entry),
        *_capture_row(inv, entry),
        *_tables_row(inv, name),
        *_question_rows(inv, reason_as, entry),
    ]
    if claims_not_discussed:
        n = claims_not_discussed
        rows.append(
            InventoryRow(
                CLAIMS,
                undiscussed_sentence(n, claims_counted, undiscussed_as),
                printed=True,
            )
        )
    return rows


def printed_rows(
    inv: LimitationInventory,
    *,
    quote: Callable[[str], str] = _plain_quote,
    name: Callable[[str], str] = str,
    entry: Callable[[str], str] = str,
    claims_not_discussed: int | None = None,
    claims_counted: int = 0,
    undiscussed_as: str = NOT_DISCUSSED,
) -> list[InventoryRow]:
    """The rows section 11 prints: each one that states a limit, at most eight, an open
    question's reason by its label."""
    rows = inventory_rows(
        inv,
        quote=quote,
        name=name,
        reason_as=reason_label,
        entry=entry,
        claims_not_discussed=claims_not_discussed,
        claims_counted=claims_counted,
        steps_named=STEPS_NAMED,
        undiscussed_as=undiscussed_as,
    )
    return [row for row in rows if row.printed]


# How many callers whose code the run holds an open question names; the rest are counted.
_CALLERS_NAMED = 2


def question_lines(
    inv: LimitationInventory,
    quote: Callable[[str], str] = _plain_quote,
    name: Callable[[str], str] = str,
) -> tuple[list[str], list[str]]:
    """The open questions as the limitations' writer is shown them: those every routine of
    which has listed code, with the listings, and the others; each with its analyst, why
    it was filed and the entries it cites."""
    marked: list[str] = []
    other: list[str] = []
    for question in inv.questions:
        head = (
            f"{quote(question.question)} (filed by {name(question.agent) or 'an analyst'} as "
            f"{question.reason}"
            + (f"; cites {', '.join(question.cites)}" if question.cites else "")
            + ")"
        )
        called = _callers_held(question, inv.image_bases)
        if question.all_listed:
            marked.append(
                f"{head}: every routine it names has listed code: "
                + "; ".join(
                    f"{_hexes([a], inv.image_bases)} in {', '.join(ids)}"
                    for a, ids in question.listed
                )
                + (" (after it was filed)" if question.listed_after else "")
                + called
            )
        else:
            other.append(head + called)
    return marked, other


def _callers_held(question: InventoryQuestion, bases: Sequence[int]) -> str:
    """The callers of what the question names whose code the run holds, with its entries."""
    if not question.callers:
        return ""
    named = ", ".join(
        f"{_hexes([caller], bases)} in {', '.join(ids)}"
        for caller, ids in question.callers[:_CALLERS_NAMED]
    )
    more = len(question.callers) - _CALLERS_NAMED
    return f"; code of its callers: {named}" + (f" and {more} more" if more > 0 else "")
