"""What the limitations paragraph rests on, read off the run for the agreement round.

The composer writes section 11's paragraph from the run's recorded limitations
and its open questions (``composer_pro.analyst_bundle("limitations")``), and
nothing held it to the ledger: haiku8's said the reversing tools failed, "so
control flow was read from the function index", while every decompile and
disassembly that failed had been answered by a later call (T-526). Read here,
from the ledger and the report alone:

* **The failed calls**: each call that ran and failed (a repeat answered from
  an earlier entry is not one), with the addresses it was asked for. Whether a
  later call redid it is read off the one redo map the run summary and the
  agreement round's answered facts read (``redone_calls.redo_map``, T-494 D6:
  the same question asked again and answered whole; T-600); a call asked for no
  address is redone only by the same question asked again. A call no later call
  redid keeps the later calls that answered for some of its addresses
  (``agreement_facts.answered_later``, T-396), so the fact can say which ones.
* **The tools not run**: each ``server.<key>.<tool>_unavailable(<reason>)`` the
  run recorded as a limitation or an operator choice, and how many of a
  server's tools the job withheld from the agents.
* **The recorded limitations**: every other reason the run recorded, but the
  note on how an analyst's answer was read (its claims begun and read), which
  says how the platform read the answer, not what the run could not establish.
* **The open questions**: each one the analysts filed, by why it was left open;
  one filed on a failed call or a missing tool names the addresses it is
  about, and a question a later call answered is marked so, never dropped.

Each is a value read once; the text it carries (a tool's message, a reason, a
model's question) is shown quoted by the caller, a tool's message and a reason
scrubbed first as an event payload is (paths to their last segment) and every
URL left out. Linear in the ledger and the report.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from malspark.agents.function_map import one_spelling
from malspark.pipeline.events import scrub
from malspark.reporting.agreement_facts import AnsweredLater, asked_addresses
from malspark.reporting.redone_calls import Redo, redo_map
from malspark.schemas.evidence import entry_ids_in

__all__ = [
    "FailedCall",
    "LimitationFacts",
    "NotRun",
    "OpenQuestion",
    "limitation_facts",
    "recorded_reasons",
]

# The reasons an open question is filed under that say a tool could not answer:
# the questions the limitations paragraph's failure sentences rest on.
FAILURE_REASONS = ("tool_failed", "no_capable_tool")
# What a reason code may be: the platform's own snake-case word.
_REASON_WORD = re.compile(r"\s*([a-z][a-z_]{0,39})\b")
# A tool the run could not offer, as ``ToolUnavailable.degradation_reason`` writes it.
_UNAVAILABLE = re.compile(r"server\.[\w-]+\.([\w.-]+?)_unavailable\(")
# A tool a server offers that the job withheld from the agents, as the server's
# registry writes it among the operator choices.
_WITHHELD = re.compile(r"\bis withheld:")
# A URL as it stands in a message, which the scrub leaves as its scheme and host.
_URL = re.compile(r"\b[a-zA-Z][\w+.-]*://[^\s,;()]*")


# A digest or an identifier as long as one, which a message repeats in full.
_DIGEST = re.compile(r"\b[0-9a-fA-F]{32,}\b")
# The note the analyst answer's reader records when it could not read every
# claim (``base_agent.claims_unread_sentence``): how the platform read an
# answer, not what the run could not establish.
_ANSWER_READ_NOTE = re.compile(r"^The \S+ analyst's answer\b[^.]*? began \d+ claim\(s\)")


def _plain(text: str) -> str:
    """A tool's message or a reason as a fact quotes it: scrubbed as an event payload is
    (a path to its last segment, a credential masked), and every URL left out."""
    return _URL.sub("a URL", scrub(text))


def _first_clause(text: str) -> str:
    """A tool's message as a fact quotes it: its first clause, a digest in it named so."""
    return _DIGEST.sub("a digest", _plain(text).split(";", 1)[0].strip())


@dataclass(frozen=True)
class FailedCall:
    """A call that failed, the addresses it was asked for, and the later calls that redid it."""

    entry: str
    tool: str
    error: str
    asked: tuple[int, ...] = ()
    # Each address a later call answered for, with that call's id, by the
    # agreement round's address rule: what a call no later call redid says.
    answered: tuple[tuple[int, str], ...] = ()
    # The later calls that redid it (``redone_calls.redo_map``).
    redone_by: tuple[str, ...] = ()
    # Whether the call lists code (decompiled or disassembled).
    lists_code: bool = False
    # The kind its entry stored (``tool_kinds.kind_of``), else the kind its code
    # is read as (``tool_kinds.code_family_kind``); ``""`` for neither.
    kind: str = ""

    @property
    def redone(self) -> bool:
        """Whether later calls redid it for every address it was asked for."""
        return bool(self.redone_by)


@dataclass(frozen=True)
class StepNotRun:
    """A step the run made no call for: its entry, its tool and the reason the entry gives."""

    entry: str
    tool: str
    reason: str


@dataclass(frozen=True)
class NotRun:
    """A tool the run could not offer, and why."""

    tool: str
    reason: str


@dataclass(frozen=True)
class OpenQuestion:
    """A question an analyst left open: why, the entries it cites, the addresses it names."""

    question: str
    reason: str
    cites: tuple[str, ...] = ()
    addresses: tuple[int, ...] = ()
    # The analyst its table names as the one that filed it.
    agent: str = ""


@dataclass(frozen=True)
class LimitationFacts:
    """Everything the limitations paragraph is held to."""

    failed: tuple[FailedCall, ...] = ()
    # The steps the run made no call for, each with the reason its entry gives.
    steps_not_run: tuple[StepNotRun, ...] = ()
    not_run: tuple[NotRun, ...] = ()
    withheld: int = 0
    recorded: tuple[str, ...] = ()
    questions: tuple[OpenQuestion, ...] = ()


def _error(entry: Any) -> str:
    """A failed call's message: its error, else the message its answer carries."""
    said = str(getattr(entry, "error", None) or "").strip()
    if said:
        return said
    output = str(getattr(entry, "output", None) or "").strip()
    try:
        parsed = json.loads(output)
    except ValueError:
        return output
    found = parsed.get("error") if isinstance(parsed, dict) else None
    if isinstance(found, dict):
        found = found.get("message") or found.get("code")
    return str(found).strip() if found else output


def steps_not_run(entries: Iterable[Any], redone: Sequence[Redo] | None = None) -> list[StepNotRun]:
    """Each step the run made no call for, in ledger order, but one a later call of the same
    question answered (``redone``)."""
    from malspark.pipeline.triage_pack import NOT_RUN_PREFIX
    from malspark.schemas.evidence import step_not_run

    entries = list(entries)
    held = [entry for entry in entries if step_not_run(entry)]
    if not held:
        return []
    answered = {redo.entry_id for redo in (redo_map(entries) if redone is None else redone)}
    return [
        StepNotRun(
            entry=str(entry.id or ""),
            tool=str(entry.tool or ""),
            reason=_error(entry).removeprefix(NOT_RUN_PREFIX).strip(),
        )
        for entry in held
        if str(entry.id or "") not in answered
    ]


def failed_calls(
    entries: Iterable[Any],
    answered: Sequence[AnsweredLater],
    bases: Sequence[int],
    redone: Sequence[Redo] | None = None,
) -> list[FailedCall]:
    """Each call that ran and failed, in ledger order, with the later calls that redid it:
    ``redone``, the redo map the answered facts were read with, read off the entries
    when not given. A step the run made no call for is none (:func:`steps_not_run`)."""
    from malspark.core.undeclared_tools import entry_lists_any_code
    from malspark.reporting.tool_kinds import code_family_kind, kind_of
    from malspark.schemas.evidence import step_not_run

    entries = list(entries)
    redid = {
        redo.entry_id: redo.answered_by
        for redo in (redo_map(entries) if redone is None else redone)
    }
    by_failed: dict[str, dict[int, str]] = {}
    for link in answered:
        by_failed.setdefault(link.failed, {}).setdefault(link.address, link.answered)
    out: list[FailedCall] = []
    for entry in entries:
        if getattr(entry, "ok", True) or getattr(entry, "repeated_of", None):
            continue
        if step_not_run(entry):
            continue
        entry_id = str(getattr(entry, "id", "") or "")
        asked = tuple(dict.fromkeys(one_spelling(a, bases) for a in asked_addresses(entry)))
        linked = by_failed.get(entry_id, {})
        out.append(
            FailedCall(
                entry=entry_id,
                tool=str(getattr(entry, "tool", "") or ""),
                error=_first_clause(_error(entry)),
                asked=asked,
                answered=tuple((a, linked[a]) for a in asked if a in linked),
                redone_by=redid.get(entry_id, ()),
                lists_code=entry_lists_any_code(entry),
                kind=kind_of(entry) or code_family_kind(entry),
            )
        )
    return out


def _parenthesised(text: str, start: int) -> str:
    """The text from ``start`` up to the bracket that closes the one opened before it."""
    depth = 1
    for at in range(start, len(text)):
        if text[at] == "(":
            depth += 1
        elif text[at] == ")":
            depth -= 1
            if not depth:
                return text[start:at]
    return text[start:]


def _not_run(lines: Iterable[str]) -> tuple[list[NotRun], int, list[str]]:
    """The tools not run, the count withheld, and every other line, in order."""
    not_run: list[NotRun] = []
    withheld = 0
    rest: list[str] = []
    for line in lines:
        found = _UNAVAILABLE.match(line.strip())
        if found:
            reason = _parenthesised(line.strip(), found.end())
            not_run.append(NotRun(tool=found.group(1), reason=_plain(reason)))
        elif _WITHHELD.search(line):
            withheld += 1
        else:
            rest.append(line)
    return not_run, withheld, rest


def _cell(columns: Sequence[str], row: Sequence[Any], name: str) -> str:
    """A table row's cell under the column ``name``, or empty."""
    at = columns.index(name) if name in columns else -1
    return str(row[at]).strip() if 0 <= at < len(row) else ""


def open_questions(report: Any, bases: Sequence[int]) -> list[OpenQuestion]:
    """The questions the run left open, as its own table lists them, each once."""
    for section in getattr(report, "sections", None) or []:
        from malspark.reporting.section_agreement import _addresses_named

        columns = list(getattr(section, "columns", None) or [])
        if getattr(section, "key", "") != "open_questions" or "Question" not in columns:
            continue
        out: dict[tuple[str, str], OpenQuestion] = {}
        for row in getattr(section, "rows", None) or []:
            question = _cell(columns, row, "Question")
            if not question:
                continue
            code = _REASON_WORD.match(_cell(columns, row, "Why open"))
            reason = code.group(1) if code else "other"
            named = f"{question} {_cell(columns, row, 'What would answer it')}"
            out.setdefault(
                (question, reason),
                OpenQuestion(
                    question=question,
                    reason=reason,
                    cites=tuple(sorted(entry_ids_in(_cell(columns, row, "Evidence")))),
                    addresses=tuple(
                        dict.fromkeys(one_spelling(a, bases) for a in _addresses_named(named))
                    ),
                    agent=_cell(columns, row, "Agent"),
                ),
            )
        return list(out.values())
    return []


def recorded_reasons(report: Any) -> tuple[list[NotRun], int, list[str]]:
    """The tools the run could not offer, the count withheld from the agents, and every
    other limitation the run recorded, read off the report's reasons as they stand."""
    reasons = [str(r) for r in getattr(report, "degradation_reasons", None) or [] if str(r).strip()]
    choices = [str(c) for c in getattr(report, "operator_choices", None) or [] if str(c).strip()]
    not_run, withheld, rest = _not_run(dict.fromkeys([*reasons, *choices]))
    # An operator choice that is no tool left out is the operator's, not the run's limitation.
    held = set(reasons)
    recorded = [_plain(line) for line in rest if line in held and not _ANSWER_READ_NOTE.match(line)]
    return not_run, withheld, recorded


def limitation_facts(
    report: Any,
    entries: Iterable[Any],
    answered: Sequence[AnsweredLater],
    bases: Sequence[int],
    redone: Sequence[Redo] | None = None,
) -> LimitationFacts:
    """The facts the limitations paragraph is held to, read off the report and its ledger."""
    not_run, withheld, recorded = recorded_reasons(report)
    return LimitationFacts(
        failed=tuple(failed_calls(entries, answered, bases, redone)),
        steps_not_run=tuple(steps_not_run(entries, redone)),
        not_run=tuple(not_run),
        withheld=withheld,
        recorded=tuple(recorded),
        questions=tuple(open_questions(report, bases)),
    )
