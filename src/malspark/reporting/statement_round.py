"""The round that names the entry each statement of a report rests on, before it is printed.

:func:`check_statements` runs after the sections are written and before the agreement question,
as ``reporting.statement_check`` says:

- ``question``: the statements that name no entry are asked about;
- ``reading``: a reader is first shown every statement a model wrote with its rows of the record
  (``statement_reading``). One it finds carried by an entry nothing named gets that entry. One
  of which a part is not carried is searched for in the whole record and read again. Those it
  objects to are asked about.

The writer is asked for the row that shows the sentence, or for none, a section's together, and
once more where the row it gave could not be used. Then a reader is shown the sentence with the
entries of those rows alone, and gives the rows that show it together and the part they do not
show. Only where nothing is missing are the entries of its rows written behind the sentence, as
its section's writers cite; one named of which it gave no row is not.

No statement is changed, and none is left out: one for which no entry holds stands as its writer
wrote it and is recorded as one without evidence, with the reason. One that got no usable answer
is recorded as not settled, and the report's degradation reasons count it. A fault of the check
stays with its statement and never ends the round.

Never asked about, only recorded: the family, the category and a text in which no entry can be
written; and, unless the reader found a row that says otherwise, the limitations, advice, and what
speaks of the judge's decision or of how far the analysis went (``statement_nature``).

The texts of the questions and the rules that hold their answers are ``statement_questions``.
Every entry named, and every statement that stays without one, is a row of the run's validation
record, which the bundle lists.
"""

from __future__ import annotations

import asyncio
import copy
import logging
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Literal

from malspark.core.spend import SpendCeilingStop, agent_ceiling_set, spend_ceiling_set
from malspark.llm.transient import fault_for_log
from malspark.pipeline.events import safe_finding_value, scrub
from malspark.pipeline.feedback_mode import feeds_back
from malspark.pipeline.validation import EntryTexts, ValidationTally, Violation
from malspark.reporting import statement_questions as asked
from malspark.reporting.section_agreement import _procedure_check
from malspark.reporting.statement_entries import NOTHING_YET
from malspark.reporting.statement_nature import (
    gives_advice,
    judged_words,
    of_the_report,
    only_names_its_topic,
)
from malspark.reporting.statement_questions import Held, Request, Rules, Unit
from malspark.reporting.statement_reading import Reader, Reading
from malspark.reporting.statements import (
    ADVICE,
    RECORD,
    SECTION,
    Place,
    Statement,
    _paragraphs,
    _record_of,
    by_place,
    cited_in,
    statements_of,
    written_back,
)

if TYPE_CHECKING:
    from malspark.reporting.models import ClaimInForceRow, MalwareReport

logger = logging.getLogger(__name__)

type Mode = Literal["question", "reading"]

# Who the run's record names for the round's rows.
STATEMENTS_PRODUCER = "statements"
# What the token ledger names its calls: a statement read, its writer asked, and the entries its
# writer named read.
READING_CALL = "statement reading"
QUESTION_CALL = "statement question"
CONFIRM_CALL = "statement confirmation"

# A statement has an entry named for it that it did not name.
ENTRY_NAMED_CODE = "statement.entry_named"

# A statement for which no entry was found to hold: it stands as its writer wrote it.
WITHOUT_EVIDENCE_CODE = "statement.without_evidence"

# A statement its writer was not asked about: it speaks of the report, its decision or its
# analysis, or gives advice.
KEPT_CODE = "statement.kept"

# A statement the check came to no end on: unanswered, by its writer or by a reader, where no entry
# can be written, with a citation its text may not carry, or as the check failed on it.
NOT_SETTLED_CODE = "statement.not_settled"

# The rows of the whole record a second search adds at most.
_SEARCHED_ROWS = 12
# The number of the first row added for a statement by its writer's answer: below any other's.
_NAMED_ROWS = -10
# Failed calls after which no further one is made.
_FAILED_CALLS = 3
# The characters the heads of a request's two parts take.
_HEADS = 60
# The least of the record a request has room for, however small the model's window.
_LEAST_ROOM = 4_000


@dataclass
class StatementRound:
    """What the round did: its counts, the rows of the run's record, and what it could not do."""

    summary: dict[str, Any] = field(default_factory=dict)
    tally: ValidationTally = field(default_factory=ValidationTally)
    degradations: list[str] = field(default_factory=list)


async def check_statements(
    reporter: Any,
    report: MalwareReport,
    *,
    mode: Mode,
    narrative_written: bool = True,
    claims: Iterable[ClaimInForceRow] = (),
    citable_ids: Iterable[str] = (),
    items: Any = None,
    evidence_texts: EntryTexts | None = None,
    at_once: int | None = 1,
) -> StatementRound:
    """Hold the statements of ``report`` to its record and write back what follows.

    ``reporter`` is the narrative round's agent (``NarrativeAgent.ask``), whose models read
    and answer; ``at_once`` how many requests run together, ``None`` for no limit. The report
    is written once, when every answer is in: a round that fails leaves it as it was, with the
    reason said. Never raises.
    """
    heard = list(getattr(reporter, "degradations", None) or [])
    done = StatementRound()
    if reporter is None or evidence_texts is None:
        why = "this run has no report model" if reporter is None else "it has no evidence entries"
        done.degradations.append(
            f"The statements of the report were not checked ({why}); they stand as written."
        )
        return done
    rules = Rules(evidence_texts, tuple(dict.fromkeys(str(value) for value in citable_ids)), items)
    try:
        run = _Round(reporter, report, rules, tuple(claims), mode, at_once)
        await run.check(narrative_written)
        done = await asyncio.to_thread(run.written)
    except Exception as exc:  # noqa: BLE001 — a failed round leaves the report as written
        logger.error("statement check: the round failed (%s).", _fault(exc))
        done.degradations.append(
            f"The statements of the report were not checked ({type(exc).__name__}); they stand "
            "as written."
        )
    said = list(getattr(reporter, "degradations", None) or [])
    done.degradations[:0] = [str(reason) for reason in said if reason not in heard]
    return done


@dataclass
class _Found:
    """What became of one statement."""

    unit: Unit
    # The reading's last answer, and the writer's.
    read: Held | None = None
    wrote: Held | None = None
    # What a reader said of it with the entries its writer named.
    look: Held | None = None
    # Whether it is asked of its writer, and whether it never is for what it says.
    open: bool = False
    unasked: bool = False


class _Round:
    """One run of the round over one report."""

    def __init__(
        self,
        reporter: Any,
        report: MalwareReport,
        rules: Rules,
        claims: Sequence[ClaimInForceRow],
        mode: Mode,
        at_once: int | None,
    ) -> None:
        self.reporter, self.report, self.mode = reporter, report, mode
        self.claims = claims
        self.calls = asked.calls_of(rules.entries)
        ledger = getattr(reporter, "token_ledger", None)
        # Under a price limit each call is held at what the ones before it left.
        limited = spend_ceiling_set(ledger) or agent_ceiling_set(ledger, _reporter_key())
        self.at_once = 1 if limited else at_once
        self.found: list[_Found] = []
        self.statements: list[Statement] = []
        self.requests: Counter[str] = Counter()
        self.again = 0
        # Why calls failed or were not made, each once, and how many failed.
        self.faults: dict[str, None] = {}
        self.failed = 0
        self.stopped = False
        # The statement after each one asked about, by the unit's id.
        self.after: dict[str, str] = {}
        # The words that only name what their paragraph is about, by place and number.
        self.topics: set[tuple[str, int]] = set()
        self.judged = judged_in(report)
        sure = (report.overall_confidence, report.attribution.family_confidence)
        self.rules = replace(
            rules, judged=self.judged, sure=tuple(one for one in sure if one is not None)
        )
        # The run as statements are asked of it, once it is read.
        self.reader: Reader | None = None
        self.added = _NAMED_ROWS
        # What the check failed on, by the statement's place and number: the fault's type.
        self.broke: dict[tuple[str, int], str] = {}

    # -- asking ------------------------------------------------------------

    async def check(self, narrative_written: bool) -> None:
        reader = await asyncio.to_thread(self._read_the_run, narrative_written)
        if self.mode == "reading":
            await self._reading(reader)
        else:
            for found in self.found:
                found.open = True
        for found in self.found:
            try:
                own = found.open and self._never_asked(found)
            except Exception as exc:  # noqa: BLE001 — a fault stays with its statement
                self._fails_on(found.unit.statement, exc)
                own = False
            if own or self.stopped or _key(found.unit.statement) in self.broke:
                found.open = False
                found.unasked = own
        await self._question([found for found in self.found if found.open])

    def _read_the_run(self, narrative_written: bool) -> Reader:
        """The statements with their rows, in the order of the report."""
        self.statements = statements_of(self.report, narrative_written=narrative_written)
        reader = self.reader = Reader.of(self.rules.entries, self.claims)
        begins: dict[str, list[int]] = {}
        self.topics = _topics(self.statements)
        checked = [
            one
            for one in self.statements
            if one.states and one.kind != ADVICE and (one.place, one.number) not in self.topics
        ]
        if self.mode == "question":
            checked = [one for one in checked if reader.grounds.rests_on(one).by == NOTHING_YET]
        after = {
            (one.place, one.number): one.text
            for one in self.statements
            if one.states and one.number > 1
        }
        for number, one in enumerate(checked, 1):
            if one.place not in begins:
                begins[one.place] = _paragraphs(one.stands_in.text if one.stands_in else one.text)
            unit = Unit(
                reader.of_statement(one),
                id=f"u{number:03d}",
                paragraph=bisect_right(begins[one.place], one.start),
            )
            self.found.append(_Found(unit))
            self.after[unit.id] = after.get((one.place, one.number + 1), "")
        return reader

    def _never_asked(self, found: _Found) -> bool:
        """Whether a statement is what the judge decided, or what the report says of itself and no
        row was found to speak against."""
        one = found.unit.statement
        if _fixed(one) or (found.read is not None and found.read.status == asked.OTHERWISE):
            return _fixed(one)
        said = found.unit.sentence
        return nature_of(one, said, self.judged) != FINDING

    def _fails_on(self, one: Statement, exc: Exception) -> None:
        """Keep a fault of the check with the statement it came from, which stands as written."""
        logger.warning("statement check: it failed on a statement (%s).", _fault(exc))
        self.broke.setdefault((one.place, one.number), type(exc).__name__)

    async def _reading(self, reader: Reader) -> None:
        """Ask the reader, and once more of what it found no row for, with rows searched for."""
        quiet = copy.copy(self.reporter)
        # The rows are the question's: it offers no tool to read others.
        quiet.ledger_reads = None
        units = [found.unit for found in self.found]
        first = await self._ask(quiet, units, READING_CALL)
        again: list[Unit] = []
        for found in self.found:
            found.read = held = first[found.unit.id]
            if held.void or held.status != asked.NOT_IN_ENTRY:
                continue
            try:
                more = await asyncio.to_thread(_searched, reader, found.unit.reading, held.words)
            except Exception as exc:  # noqa: BLE001 — a fault stays with its statement
                self._fails_on(found.unit.statement, exc)
                continue
            if more is not None:
                found.unit = replace(
                    found.unit,
                    reading=more,
                    void="",
                    says=(
                        f"A first reading found nothing for: {asked.quoted(held.words[:200])}. "
                        "Rows were added since. Judge the whole sentence anew."
                    ),
                )
                again.append(found.unit)
        second = await self._ask(quiet, again, READING_CALL)
        for found in self.found:
            later = second.get(found.unit.id)
            if later is not None and not later.void:
                found.read = later
            held = found.read or asked.NOT_READ
            if held.void or held.status not in (asked.OTHERWISE, asked.NOT_IN_ENTRY):
                continue
            if _key(found.unit.statement) in self.broke:
                continue
            found.open = True
            words = asked.quoted(held.words)
            found.unit.void = ""
            found.unit.says = (
                f"THE CHECK SAYS: {held.entry} says otherwise: {words}"
                if held.status == asked.OTHERWISE
                else f"THE CHECK SAYS: no row found for: {words}"
            )

    async def _question(self, found: Sequence[_Found]) -> None:
        """Ask the writer about the open statements, a section's together."""
        checks = _procedure_check(self.report)
        for one in found:
            one.unit.after = self.after.get(one.unit.id, "")
            place = one.unit.statement.place
            if place.startswith("procedures."):
                self.rules.checks[place] = checks(one.unit.statement.subject.strip().upper())
        held = await self._ask(
            self.reporter, [one.unit for one in found], QUESTION_CALL, by_section=True
        )
        for one in found:
            one.wrote = held[one.unit.id]
        await self._confirm([one for one in found if one.wrote and one.wrote.entries])

    async def _confirm(self, found: Sequence[_Found]) -> None:
        """Have a reader give of each statement the rows that show it, of the entries its writer
        named, and what they do not show."""
        found = [
            one
            for one in found
            if one.wrote and not one.wrote.void and _key(one.unit.statement) not in self.broke
        ]
        if not found or self.stopped or self.reader is None:
            return
        try:
            quiet = copy.copy(self.reporter)
            quiet.ledger_reads = None
            units = [
                await asyncio.to_thread(self._with_its_rows, self.reader, one) for one in found
            ]
            said = await self._ask(quiet, units, CONFIRM_CALL)
        except Exception as exc:  # noqa: BLE001 — without it the statements stand as written
            logger.warning("statement check: the second reading failed (%s).", _fault(exc))
            self.faults[f"the reading failed: {type(exc).__name__}"] = None
            return
        for one in found:
            one.look = said[one.unit.id]

    def _with_its_rows(self, reader: Reader, found: _Found) -> Unit:
        """The unit of ``found`` for a reader of what its writer named and of nothing else: those
        entries beside the ones it cites, and the whole of each object a row was copied from."""
        unit, wrote = found.unit, found.wrote or asked.NOT_READ
        one = unit.statement
        entries = tuple(dict.fromkeys(entry for entry, _row in wrote.named))
        alone = replace(one, cites=(*entries, *one.cites), of_paragraph=())
        # Without the claims, whose entries would stand beside those named.
        rows = replace(reader.run, claims=(), _claim_words=[]).beside(alone)
        shown_whole = {held.entry for held in rows.entries if held.whole}
        more = []
        for entry, row in wrote.named:
            if entry in shown_whole:
                continue
            whole = self.rules.object_of(entry, row)
            self.added -= 1
            if (named := reader.run.named_row(entry, whole or row, self.added)) is not None:
                more.append(named)
        return replace(
            unit,
            reading=replace(unit.reading, rows=replace(rows, found=tuple(more))),
            says=f"Named for it: {', '.join(entries)}.",
            void="",
            after="",
        )

    async def _ask(
        self,
        reporter: Any,
        units: Sequence[Unit],
        call: str,
        *,
        by_section: bool = False,
    ) -> dict[str, Held]:
        """The answer held to each of ``units``, a void or missing one asked once more. A request
        answered for fewer than half of its statements is one that was not answered."""
        prompt, name, check = {
            READING_CALL: (asked.READER_PROMPT, "answer", self.rules.reader),
            QUESTION_CALL: (asked.WRITER_PROMPT, "rows", self.rules.writer),
            CONFIRM_CALL: (asked.CONFIRM_PROMPT, "rows", self.rules.confirmed),
        }[call]
        out = {unit.id: asked.NOT_READ for unit in units}
        todo = list(units)
        for retry in (False, True):
            if not todo or self.stopped:
                break
            requests = await asyncio.to_thread(self._packed, todo, len(prompt), by_section)
            self.requests[call] += len(requests)
            self.again += len(requests) if retry else 0
            answers = await self._sent(reporter, requests, prompt, call)
            todo = []
            for request, answer in zip(requests, answers, strict=True):
                if answer is None:
                    # A call that failed is not made again, nor is one after the price limit.
                    continue
                got = asked.answers_of(answer, [unit.id for unit in request.units], name)
                if 2 * len(got) < len(request.units):
                    got = {}
                for unit in request.units:
                    said = got.get(unit.id)
                    try:
                        held = check(said, unit, request.record) if said else asked.NOT_READ
                    except Exception as exc:  # noqa: BLE001 — a fault stays with its statement
                        self._fails_on(unit.statement, exc)
                        continue
                    out[unit.id] = held
                    if held.void:
                        unit.void = held.void
                        # A finding on an answer is asked where findings are fed back, an answer
                        # that could not be read in every mode (``validation.feedback``).
                        if said is None or feeds_back():
                            todo.append(self._with_rows_for(unit, held.seek))
        return out

    def _with_rows_for(self, unit: Unit, values: Sequence[str]) -> Unit:
        """``unit`` with the rows of the whole record that hold ``values`` and are not shown."""
        if not values or self.reader is None:
            return unit
        try:
            more = _searched(self.reader, unit.reading, ", ".join(values))
        except Exception as exc:  # noqa: BLE001 — the question goes on without them
            logger.warning("statement check: no further row was found (%s).", _fault(exc))
            return unit
        return unit if more is None else replace(unit, reading=more)

    def _packed(self, units: Sequence[Unit], prompt: int, by_section: bool) -> list[Request]:
        from malspark.llm.context_window import chars_for_tokens

        cap = int(getattr(self.reporter, "output_cap", 0) or 0)
        window = int(getattr(self.reporter, "window_tokens", 0) or 0)
        room = asked.REQUEST_CHARS
        if window > 0:
            room = min(room, chars_for_tokens(max(0, window - cap)))
        room = max(room - prompt - _HEADS, _LEAST_ROOM)
        at_most = asked.answers_at_most(cap)
        sections: dict[str, list[Unit]] = {}
        for unit in units:
            key = unit.statement.place.partition(".")[0] if by_section else ""
            sections.setdefault(key, []).append(unit)
        return [
            request
            for section in sections.values()
            for request in asked.packed(section, self.calls, room, at_most)
        ]

    async def _sent(
        self, reporter: Any, requests: Sequence[Request], prompt: str, call: str
    ) -> list[str | None]:
        """The text each request was answered with, ``None`` for one that failed or was not
        sent."""
        slots = asyncio.Semaphore(self.at_once) if self.at_once else None

        async def _one(request: Request) -> str | None:
            if slots is None:
                return await self._answer(reporter, request, prompt, call)
            async with slots:
                return await self._answer(reporter, request, prompt, call)

        async with asyncio.TaskGroup() as group:
            tasks = [group.create_task(_one(request)) for request in requests]
        return [task.result() for task in tasks]

    async def _answer(self, reporter: Any, request: Request, prompt: str, call: str) -> str | None:
        from langchain_core.messages import HumanMessage, SystemMessage

        from malspark.llm.answer_text import structured_answer_text
        from malspark.reporting.narrative_agent import _message_text

        if self.stopped:
            return None
        try:
            turns = [SystemMessage(content=prompt), HumanMessage(content=request.text())]
            reply = await reporter.ask(turns, call=call, what=f"{call}'s")
            return structured_answer_text(reply, _message_text)
        except SpendCeilingStop as stop:
            self.stopped = True
            self.faults[safe_finding_value(stop, whole=True)] = None
        except Exception as exc:  # noqa: BLE001 — a failed call leaves its statements as written
            logger.warning("statement check: a %s call failed (%s).", call, _fault(exc))
            self.failed += 1
            self.faults[f"a call failed: {type(exc).__name__}"] = None
            self.stopped = self.stopped or self.failed >= _FAILED_CALLS
        return None

    # -- writing back ------------------------------------------------------

    def written(self) -> StatementRound:
        """Write what follows from the answers into the report, each place once, and say it."""
        done = StatementRound()
        write = _Writing(self.report, self.rules, self._fails_on)
        counts: Counter[str] = Counter()
        rows: list[Violation] = []
        # The last answer to each statement none held for, by what it counts as.
        silent: dict[str, list[Held]] = {"not read": [], "not answered": [], "not read again": []}
        ends: list[tuple[Violation | None, str]] = []
        for found in self.found:
            try:
                ends.append(self._follows(found, write))
            except Exception as exc:  # noqa: BLE001 — a fault stays with its statement
                write.drop(found.unit.statement)
                self._fails_on(found.unit.statement, exc)
                ends.append((None, ""))
        write.write(self.statements)
        for found, (row, count) in zip(self.found, ends, strict=True):
            one = found.unit.statement
            if fault := self.broke.get(_key(one)):
                end = f"stands as written, since the check failed on it ({fault})"
                row, count = _row(NOT_SETTLED_CODE, one, end), "check failed"
            counts[count] += 1
            if count in silent:
                by = {"not read": found.read, "not answered": found.wrote}
                last = by.get(count, found.look)
                silent[count].append(last or asked.NOT_READ)
            if row is not None:
                rows.append(row)
        done.tally.count(rows)
        done.tally.retries = self.again
        done.tally.record_unresolved(STATEMENTS_PRODUCER, rows)
        unread, unsettled = counts["not read"], counts["not answered"]
        again = counts["not read again"]
        done.summary = {
            "mode": self.mode,
            "statements": len(self.found),
            "requests": dict(self.requests),
            "asked again": self.again,
            **dict(sorted(counts.items())),
        }
        if unread:
            why = self._why(silent["not read"])
            done.degradations.append(
                f"The statement check did not read {unread} of the report's {len(self.found)} "
                f"statements ({why}); they stand as written."
            )
        if unsettled:
            why = self._why(silent["not answered"])
            done.degradations.append(
                f"The statement check got no answer from the writer on {unsettled} statements it "
                f"asked about ({why}); they stand as written."
            )
        if again:
            why = self._why(silent["not read again"])
            done.degradations.append(
                f"The statement check got no answer from a reader on {again} statements their "
                f"writer named an entry for ({why}); they stand as written."
            )
        if self.broke:
            done.degradations.append(
                f"The statement check failed on {counts['check failed']} statements "
                f"({', '.join(dict.fromkeys(self.broke.values()))}); they stand as written."
            )
        return done

    def _why(self, last: Sequence[Held]) -> str:
        """Why no answer held for the statements whose ``last`` answers are given."""
        refused = sum(1 for held in last if held.void and held.void != asked.NOT_READ.void)
        why = [*self.faults]
        if refused < len(last) and not why:
            of = f"{len(last) - refused} of them" if refused else "them"
            why.append(f"no answer to {of} could be read")
        if refused:
            of = f"{refused} of them" if refused < len(last) else "them"
            why.append(f"the answers to {of} broke a rule of the check")
        return "; ".join(why)

    def _follows(self, found: _Found, write: _Writing) -> tuple[Violation | None, str]:
        """What follows for one statement: the row of the record, and what it counts as."""
        one, read, wrote = found.unit.statement, found.read, found.wrote
        if _key(one) in self.broke:
            return None, ""
        if self.mode == "reading" and (read is None or read.void):
            return None, "not read"
        if read is not None and read.status == asked.NO_FINDING:
            return None, "no finding"
        if read is not None and read.status == asked.HOLDS:
            if self._names(one, read.entry):
                return None, "holds"
            return self._borne_out(one, read, read.entries, "the reading", write)
        said = _said_by_the_check(read)
        if found.unasked:
            return _not_asked(found.unit, said)
        if not found.open:
            # After the last call that could be made.
            end = f"stands, its writer not asked: {said}"
            return _row(NOT_SETTLED_CODE, one, end), "not answered"
        if wrote is None or not wrote.status:
            end = f"stands, its writer gave no answer that could be used: {said}"
            return _row(NOT_SETTLED_CODE, one, end), "not answered"
        if wrote.status == asked.NONE:
            return _without(one, f"{said}; its writer found no row that shows it", answered=True)
        if wrote.void:
            why = safe_finding_value(wrote.void, whole=True)
            return _without(one, f"{said}; its writer named no row that stands: {why}")
        named = dict(wrote.named)
        entries = ", ".join(safe_finding_value(entry) for entry in named)
        look, by = found.look, "its writer and a reader"
        if look is None or look.void:
            why = "no reader answered whether that shows the sentence"
            if look is not None and look.void != asked.NOT_READ.void:
                void = safe_finding_value(look.void, whole=True)
                why = f"the answer of a reader of it could not be used: {void}"
            end = f"stands: its writer named {entries}, and {why}"
            return _row(NOT_SETTLED_CODE, one, end), "not read again"
        if look.status != asked.HOLDS:
            part = asked.quoted(safe_finding_value(look.words))
            because = f"its writer named {entries}; a reader found no row for {part}"
            return _without(one, because)
        if not named.keys() & set(look.entries):
            # Rows of the entries it cites itself, or none that shows its denial.
            by = "a reader"
        return self._borne_out(one, look, look.entries, by, write)

    def _borne_out(
        self, one: Statement, held: Held, entries: Sequence[str], by: str, write: _Writing
    ) -> tuple[Violation, str]:
        """What follows where a reader finds that ``entries`` show a statement."""
        if held.citable:
            return self._named(one, entries, by, write)
        near = safe_finding_value(held.entry)
        return _without(
            one, f"it denies something, and the row {by} gave of {near} does not show it"
        )

    def _names(self, one: Statement, entry: str) -> bool:
        named = (*one.cites, *(one.of_record if one.kind == RECORD else ()))
        return entry in named or entry in {self.rules.holder(key) for key in named}

    def _named(
        self, one: Statement, entries: Sequence[str], by: str, write: _Writing
    ) -> tuple[Violation, str]:
        """The row of a statement ``entries`` were named for, which its place then cites, and
        what it counts as: a citation its place refuses names no entry."""
        said = ", ".join(safe_finding_value(entry) for entry in entries)
        new = [entry for entry in entries if not self._names(one, entry)]
        if not new:
            end = f"stands on {said}, which it names; {by} gave the row"
        elif not (refused := write.cite(one, new)):
            end = f"now cites {said}, as named by {by}"
        else:
            end = f"stands; {by} named {said}, which it does not cite: "
            end += safe_finding_value(refused)
            return _row(NOT_SETTLED_CODE, one, end), "citation refused"
        return _row(ENTRY_NAMED_CODE, one, end, answered=True), "entry named"


def _fault(exc: BaseException) -> str:
    """What a log line says of ``exc``, whose words may quote a request, scrubbed as an event is."""
    return scrub(fault_for_log(exc))


def _reporter_key() -> str:
    from malspark.reporting.narrative_agent import REPORTER_AGENT_KEY

    return REPORTER_AGENT_KEY


def _said_by_the_check(read: Held | None) -> str:
    if read is None:
        return "it names no entry"
    said = {
        asked.OTHERWISE: f"{safe_finding_value(read.entry)} says otherwise",
        asked.NO_FINDING: "the sentence states no fact of the file",
    }.get(read.status, f"no row was found for {safe_finding_value(read.words)!r}")
    return f"{said} ({safe_finding_value(read.why)!r})" if read.why else said


def _row(code: str, one: Statement, end: str, *, answered: bool = False) -> Violation:
    """The record of what became of one statement, with the statement as it stood."""
    return Violation(
        code=code,
        message=(
            f"A statement of {safe_finding_value(one.label)} {end}. It read: "
            f"{safe_finding_value(one.text)!r}."
        ),
        path=one.address,
        subject=one.place,
        stood=safe_finding_value(one.text, whole=True),
        answered=answered,
    )


def _not_asked(unit: Unit, said: str) -> tuple[Violation, str]:
    """The record of a statement its writer is never asked about, and what it counts as."""
    one = unit.statement
    if _fixed(one):
        why = "stands as the judge decided it"
        if _closed(one):
            why = "stands, not asked about, as no entry can be written where it is printed"
        return _row(NOT_SETTLED_CODE, one, f"{why}: {said}"), "stands in a fixed place"
    why = "it speaks of the judge's decision, of the report or of its analysis"
    if gives_advice(unit.sentence):
        why = "it gives advice"
    end = f"stands, not asked about, as {why}: {said}"
    return _row(KEPT_CODE, one, end), "speaks of the report"


def _without(one: Statement, because: str, *, answered: bool = False) -> tuple[Violation, str]:
    """The record of a statement no entry was found to hold for, and what it counts as."""
    end = f"stands as written, without evidence: {because}"
    return _row(WITHOUT_EVIDENCE_CODE, one, end, answered=answered), "without evidence"


def _searched(reader: Reader, reading: Reading, words: str) -> Reading | None:
    """``reading`` with the rows of the whole record nearest to ``words`` it does not show,
    ``None`` where there is none."""
    alone = replace(
        reading.statement,
        text=words,
        subject="",
        before="",
        cites=(),
        of_record=(),
        of_paragraph=(),
    )
    # Without the claims, whose entries would stand as shown and not as rows found.
    run = replace(reader.run, claims=(), _claim_words=[])
    rows = reading.rows
    shown = {(one.entry, number) for one in rows.entries for number, _text in one.rows}
    shown |= {(one.entry, one.number) for one in rows.found}
    whole = {one.entry for one in rows.entries if not one.rows_in_all}
    more = [
        row
        for row in run.beside(alone).found
        if row.entry not in whole and (row.entry, row.number) not in shown
    ][:_SEARCHED_ROWS]
    return replace(reading, rows=replace(rows, found=(*rows.found, *more))) if more else None


# ---------------------------------------------------------------------------
# The report's places
# ---------------------------------------------------------------------------


def _key(one: Statement) -> tuple[str, int]:
    return one.place, one.number


def _closed(one: Statement) -> bool:
    """Whether nothing can be written where a statement stands."""
    return one.stands_in is None or one.stands_in.write is None


# The places that hold the judge's decision itself.
_JUDGED_PLACES = frozenset({"attribution.family", "malware_category"})


def _fixed(one: Statement) -> bool:
    """Whether a statement is what the judge decided, or stands where no entry can be written:
    never asked about, only recorded."""
    return _closed(one) or one.place in _JUDGED_PLACES


# What a statement is, as far as its place and its words tell.
FINDING: Literal["finding"] = "finding"
GIVES_ADVICE: Literal["advice"] = "advice"
OF_THE_REPORT: Literal["report"] = "report"


def nature_of(
    one: Statement, said: str, judged: Collection[str]
) -> Literal["finding", "advice", "report"]:
    """What ``one``, whose words without its ids are ``said``, is: advice, what the report says of
    itself (its decision, how far its analysis went), or else a finding."""
    if one.place == "limitations" or one.place in _JUDGED_PLACES or of_the_report(said, judged):
        return OF_THE_REPORT
    # Why something is advised says what the file does, unless its words advise too.
    advised = one.kind == ADVICE and not one.place.endswith(".rationale")
    return GIVES_ADVICE if advised or gives_advice(said) else FINDING


def judged_in(report: MalwareReport) -> frozenset[str]:
    """The words the judge's decision of ``report`` is told by (``judged_words``)."""
    return judged_words(
        report.verdict,
        report.severity.rating if report.severity else "",
        report.attribution.family,
        report.malware_category,
        digests=report.identity.hashes.model_dump().values(),
    )


def _record(report: MalwareReport, place: str) -> Any:
    """The record a place stands on, those of the cells included."""
    ta = report.technical_analysis
    name, _, rest = place.partition(".")
    number = rest.partition(".")[0]
    lists: dict[str, Sequence[Any]] = {"question_answers": report.question_answers}
    if ta is not None:
        lists |= {
            "configuration": ta.configuration,
            "commands": ta.commands,
            "cli_flags": ta.cli_flags,
        }
    if name in lists and number.isdigit():
        rows = lists[name]
        return rows[int(number) - 1] if 0 < int(number) <= len(rows) else None
    return _record_of(report, place)


class _Writing:
    """The citations a report gains, collected and written once a place."""

    def __init__(
        self,
        report: MalwareReport,
        rules: Rules,
        fails_on: Callable[[Statement, Exception], None],
    ) -> None:
        self.report, self.rules, self.fails_on = report, rules, fails_on
        self.said: dict[str, dict[int, str]] = {}
        # The sentences that gained a citation, by the words they had.
        self.cited: dict[str, str] = {}
        self.listed: dict[tuple[str, int], tuple[Statement, Any, tuple[str, ...]]] = {}

    def drop(self, one: Statement) -> None:
        """Take back what was to be written of one statement."""
        self.said.get(one.place, {}).pop(one.number, None)
        self.listed.pop(_key(one), None)
        self.cited.pop(" ".join(one.text.split()), None)

    def _failed(self, held: Sequence[Statement], exc: Exception) -> None:
        """Keep a fault with the statements it left as they were: the one it came from, or those
        of its place that were to change, as a place is written whole."""
        for one in held:
            if len(held) == 1 or one.number in self.said.get(one.place, {}):
                self.fails_on(one, exc)
                self.drop(one)

    def cite(self, one: Statement, entries: Sequence[str]) -> str:
        """Name ``entries`` for a statement as its section's writers do: in the sentence where
        its place cites in its sentences, else in its record's list. Why neither can be done, ""
        where one is."""
        place = one.stands_in
        refused = "its place has no room for a citation"
        if place is None or place.write is None:
            return refused
        if one.kind != RECORD or (cited_in(place.text) and not place.whole):
            text = asked.cited_with(one.text, entries)
            before = {finding.code for finding in self.rules.findings(one.place, one.text)}
            after = [f for f in self.rules.findings(one.place, text) if f.code not in before]
            if not after:
                self.said.setdefault(one.place, {})[one.number] = text
                self.cited[" ".join(one.text.split())] = text
                return ""
            refused = f"a check of its text refuses it ({after[0].code})"
        return "" if self._list(one, entries) else refused

    def _list(self, one: Statement, entries: Sequence[str]) -> bool:
        record = _record(self.report, one.place) if one.kind == RECORD else None
        if not any(hasattr(record, name) for name in _LISTS):
            return False
        self.listed[_key(one)] = (one, record, tuple(entries))
        return True

    def write(self, statements: Iterable[Statement]) -> None:
        """Every citation, each place once. The texts are worked out before the first is written.
        A place that cannot be written stands as it was, and any other failure puts the whole
        report back."""
        texts: list[tuple[list[Statement], Place, str]] = []
        for place, held in by_place(statements).items():
            said = self.said.get(place)
            stands_in = held[0].stands_in
            if not said or stands_in is None or stands_in.write is None:
                continue
            try:
                texts.append((held, stands_in, written_back(stands_in, said)))
            except Exception as exc:  # noqa: BLE001 — a fault stays with its place
                self._failed(held, exc)
        before = self.report.model_copy(deep=True)
        try:
            self._put(texts)
        except Exception:
            for name in type(before).model_fields:
                setattr(self.report, name, getattr(before, name))
            raise

    def _put(self, texts: Iterable[tuple[list[Statement], Place, str]]) -> None:
        for held, place, text in texts:
            if place.write is None:
                continue
            try:
                place.write(text)
                for one in held:
                    self._list_entries_of(one)
            except Exception as exc:  # noqa: BLE001 — a fault stays with its place
                place.write(place.text)
                self._failed(held, exc)
        # What is left are the statements whose record lists the entry.
        for one in [held[0] for held in self.listed.values()]:
            try:
                self._list_entries_of(one)
            except Exception as exc:  # noqa: BLE001 — a fault stays with its statement
                self._failed([one], exc)
        # A sentence a check marked is known by its words, so it is marked as it now reads.
        for row in self.report.flagged_statements:
            row.sentence = self.cited.get(" ".join(row.sentence.split()), row.sentence)

    def _list_entries_of(self, one: Statement) -> None:
        """Add the entry named for a statement to what its record lists, once."""
        if _key(one) in self.listed:
            _one, record, entries = self.listed[_key(one)]
            for entry in entries:
                _listed(record, entry)
            del self.listed[_key(one)]


_LISTS = ("evidence_refs", "evidence_ids", "evidence_ref")


def _listed(record: Any, entry: str) -> None:
    """Add ``entry`` to what ``record`` lists."""
    for name in ("evidence_refs", "evidence_ids"):
        held = getattr(record, name, None)
        if isinstance(held, list):
            if entry not in {str(value).strip().lower() for value in held}:
                held.append(entry)
            return
    held = str(getattr(record, "evidence_ref", "") or "").strip()
    if entry not in cited_in(held):
        record.evidence_ref = f"{held}, {entry}" if held else entry


def _topics(statements: Iterable[Statement]) -> set[tuple[str, int]]:
    """The statements that only name what the rest of their paragraph is about ("Scheduled
    tasks. The sample writes ..."), as a heading does: they state nothing to be shown."""
    out = set()
    for held in by_place(one for one in statements if one.kind == SECTION).values():
        begins = _paragraphs(held[0].stands_in.text if held[0].stands_in else "")
        at = [bisect_right(begins, one.start) for one in held]
        for n, one in enumerate(held[:-1]):
            opens = (not n or at[n - 1] != at[n]) and at[n + 1] == at[n] and held[n + 1].states
            if one.states and opens and only_names_its_topic(one.text):
                out.add((one.place, one.number))
    return out
