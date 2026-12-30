"""The round that holds each statement of a report to the record, before the report is printed.

A statement without evidence does not stand in a report. The evidence is looked for first,
then the statement's writer is asked, once, and only what stays without evidence is left out.
:func:`check_statements` runs after the sections are written and before the agreement question,
as ``reporting.statement_check`` says:

- ``reading``: a reader is shown every statement a model wrote with its rows of the record
  (``statement_reading``). One it finds carried by an entry nothing named gets that entry. One
  of which a part is not carried is searched for in the whole record and read again;
- ``question``: the statements that name no entry are asked about, and a reader is shown only
  what the writer's answer does not settle (:meth:`_Round._unsettled`): what it wrongly lets stand
  without a row, what it withdraws or answers twice with nothing that holds, and what says there
  is nothing beside its row. Each is read once, with the rows of the whole record nearest to it
  and the rows the writer named, each with the whole of its object.

The writer then gives one decision for each open statement, a section's together in a small
request of their own, and is asked once more where the answer was refused. A sentence it writes
anew is never printed on its word: a reader is shown both wordings, not told which is new, and
says which the record bears out (``statement_questions.PAIR_PROMPT``). The one it takes stands,
whole as it was written; the first one stands where it takes both, and without a citation where it
says the rows do not tell which is right. A statement goes only where its
writer and a reader find nothing that carries it, and never one that opens a list or a paragraph
that stands (``statement_nature.leads_in``). Where the reader objects to a part of it alone, the
writer is asked for a wording without that part, if it was asked only once; no code cuts one out.
What denies something or leaves it open has no row by its nature, and stays unless the reader found
no row for a fact beside it (``statement_questions.Rules.by_nature``). A statement nothing answered
stays and is recorded as not settled, and so does one whose answer could not be held or written for
a fault of the check: a fault never ends the round. A reading that failed, was cut off, was not
made or twice named no row that stands found nothing out: the statement stands, and the report's
degradation reasons count it.

Never asked about nor left out, only recorded: the family, the category, the judge's kept
reasons and a cell its row cannot stand without. Asked about only where the reader found a row
that says otherwise: the limitations, and in prose what speaks of the judge's decision or of how
far the analysis went, and of nothing else (``statement_nature``).

The texts of the three questions and the rules that hold their answers are ``statement_questions``.
Every change, and every entry named, is a row of the run's validation record, which the bundle
lists, in one list with what the agreement question leaves out.
"""

from __future__ import annotations

import asyncio
import copy
import logging
from bisect import bisect_right
from collections import Counter
from collections.abc import Awaitable, Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field, replace
from itertools import pairwise
from typing import TYPE_CHECKING, Any, Literal

from malspark.core.spend import SpendCeilingStop, agent_ceiling_set, spend_ceiling_set
from malspark.llm.transient import fault_for_log
from malspark.pipeline.events import safe_finding_value, scrub
from malspark.pipeline.feedback_mode import feeds_back
from malspark.pipeline.validation import (
    UNPUBLISHED_VALUE_CODE,
    EntryTexts,
    ValidationTally,
    Violation,
    record_flagged_statements,
    unpublished_value_violations,
)
from malspark.reporting import statement_questions as asked
from malspark.reporting.section_agreement import STATEMENT_LEFT_OUT_CODE, _procedure_check
from malspark.reporting.statement_entries import NOTHING_YET
from malspark.reporting.statement_nature import (
    finds_beside,
    gives_advice,
    judged_words,
    leads_in,
    of_the_report,
    only_limits,
    only_names_its_topic,
)
from malspark.reporting.statement_questions import Held, Request, Rules, Unit
from malspark.reporting.statement_reading import Reader, Reading, whole_object
from malspark.reporting.statements import (
    _FENCE,
    _HEADING,
    _LIST_ITEM,
    _TABLE_ROW,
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
# What the token ledger names its three calls: a statement read, two wordings of one compared, and
# its writer asked.
READING_CALL = "statement reading"
PAIR_CALL = "statement choice"
QUESTION_CALL = "statement question"

# A statement stands and has an entry named for it that it did not name.
ENTRY_NAMED_CODE = "statement.entry_named"

# A statement stands without a row: it denies something, leaves it open, speaks of the report,
# gives advice or opens what follows it.
KEPT_CODE = "statement.kept"

# A statement written anew, or with a part of it cut out.
CHANGED_CODE = "statement.changed"

# A statement that stands as written though the check objects to it: unanswered, by its writer or
# by a reader, in a fixed place, with a part no row was found for, where the rows do not tell which
# of two wordings is right, with a citation its text may not carry, or as the check failed on it.
NOT_SETTLED_CODE = "statement.not_settled"

# The rows of the whole record a second search adds at most.
_SEARCHED_ROWS = 12
# The number of the first row added for a statement by its writer's answer: below any other's.
_NAMED_ROWS = -10
# What the writer is told where a reader objects to a part of a sentence and to nothing else of it.
_WITHOUT_IT = (
    "; the check does not object to the rest. Write the sentence without that part and copy the "
    "row that shows what is left"
)
# How often the writer is asked about one statement at most.
_ASKED_AT_MOST = 2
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
    # What a reader said of a statement the writer's answers did not settle, or of its two
    # wordings, where the first one does not stand by it.
    look: Held | None = None
    # Whether the writer answered twice and neither answer held.
    refused: bool = False
    # Whether it is asked of its writer.
    open: bool = False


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
        # How often the writer was asked about each statement, by the unit's id.
        self.sent: Counter[str] = Counter()
        # Why calls failed or were not made, each once, and how many failed.
        self.faults: dict[str, None] = {}
        self.failed = 0
        self.stopped = False
        # The statement after each one asked about, by the unit's id.
        self.after: dict[str, str] = {}
        # The words that only name what their paragraph is about, by place and number.
        self.topics: set[tuple[str, int]] = set()
        severity, family = report.severity, report.attribution.family
        file = report.identity
        self.judged = judged_words(
            report.verdict,
            severity.rating if severity else "",
            family,
            report.malware_category,
            digests=file.hashes.model_dump().values(),
        )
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
                found.unit.says = "THE CHECK SAYS: it names no entry of the record"
        for found in self.found:
            try:
                own = found.open and self._never_asked(found)
            except Exception as exc:  # noqa: BLE001 — a fault stays with its statement
                self._fails_on(found.unit.statement, exc)
                own = False
            if own or self.stopped or _key(found.unit.statement) in self.broke:
                found.open = False
                found.wrote = Held(asked.STANDS) if own else None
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
        return one.place == "limitations" or gives_advice(said) or of_the_report(said, self.judged)

    def _fails_on(self, one: Statement, exc: Exception) -> None:
        """Keep a fault of the check with the statement it came from, which stands as written."""
        logger.warning("statement check: it failed on a statement (%s).", _fault(exc))
        self.broke.setdefault((one.place, one.number), type(exc).__name__)

    def _last_request(self, unit: Unit) -> str:
        """What the last request about a statement says becomes of it, "" where it stays."""
        if self.rules.by_nature(unit) or _required(self.report, unit.statement):
            return ""
        whole = unit.statement.change != "anew"
        return asked.LAST_REQUEST_WHOLE if whole else asked.LAST_REQUEST

    async def _reading(self, reader: Reader) -> None:
        """Ask the reader, and once more of what it found no row for, with rows searched for."""
        quiet = copy.copy(self.reporter)
        # The rows are the question's: it offers no tool to read others.
        quiet.ledger_reads = None
        units = [found.unit for found in self.found]
        first, _ = await self._ask(quiet, units, READING_CALL)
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
        second, _ = await self._ask(quiet, again, READING_CALL)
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
            found.unit.missing = held.words if held.status == asked.NOT_IN_ENTRY else ""
            found.unit.void = found.unit.warned = ""
            found.unit.says = (
                f"THE CHECK SAYS: {held.entry} says otherwise: {words}"
                if held.status == asked.OTHERWISE
                else _no_row_for(held.words)
            )

    async def _question(self, found: Sequence[_Found]) -> None:
        """Ask the writer about the open statements, a section's together."""
        checks = _procedure_check(self.report)
        for one in found:
            one.unit.after = self.after.get(one.unit.id, "")
            place = one.unit.statement.place
            if place.startswith("procedures."):
                self.rules.checks[place] = checks(one.unit.statement.subject.strip().upper())
        by_id = {one.unit.id: one for one in found}

        async def _read(units: Sequence[Unit], held: dict[str, Held]) -> set[str]:
            """Those of ``units`` that state no fact or that a row carries, as a reader says; the
            writer is told what the reader found no row for in the others."""
            for unit in units:
                by_id[unit.id].wrote = held[unit.id]
            await self._look([by_id[unit.id] for unit in units], READING_CALL)
            for unit in units:
                look = by_id[unit.id].look
                if look is not None and look.status == asked.NOT_IN_ENTRY:
                    part = self._objects_to_a_part(unit, look.words, every=False)
                    says = _no_row_for(look.words, part=part)
                    for one in (unit, by_id[unit.id].unit):
                        one.missing, one.says = look.words, says
            return {unit.id for unit in units if by_id[unit.id].read is not None}

        held, refused = await self._ask(
            self.reporter,
            [one.unit for one in found],
            QUESTION_CALL,
            by_section=True,
            read=_read if self.mode == "question" else None,
        )
        for one in found:
            one.wrote = held[one.unit.id]
            one.refused = refused[one.unit.id] > 1
        await self._compare(found)
        await self._look([one for one in found if self._unsettled(one)], READING_CALL)
        await self._without_a_part([one for one in found if self._asks_for_less(one)])

    async def _without_a_part(self, found: Sequence[_Found]) -> None:
        """Ask the writer, once, for a wording of each statement without the part a reader objects
        to. What it says else changes nothing."""
        if not found or self.stopped:
            return
        for one in found:
            judged = one.look or one.read or asked.NOT_READ
            one.unit.missing = judged.words
            one.unit.says = _no_row_for(judged.words, part=True)
            one.unit.void = one.unit.warned = ""
        units = [one.unit for one in found]
        held, _ = await self._ask(self.reporter, units, QUESTION_CALL, by_section=True, once=True)
        given = [one for one in found if held[one.unit.id].anew]
        for one in given:
            one.wrote = held[one.unit.id]
        await self._compare(given)

    async def _compare(self, found: Sequence[_Found]) -> None:
        """Have a reader choose between the two wordings of each statement written anew."""
        pairs = [one for one in found if one.wrote is not None and one.wrote.anew]
        for one in pairs:
            one.look = None
        await self._look(pairs, PAIR_CALL)

    def _objects_to_a_part(self, unit: Unit, words: str, *, every: bool = True) -> bool:
        """Whether ``words``, for which a reader found no row, are a part of a statement beside
        which it finds something else: to stay for that, ``every`` value of the rest stands in the
        run; to be asked for a wording without the part, one of them."""
        return not self._stands_without(unit, words) and self.rules.finds_beside(
            unit, words, every=every
        )

    def _stands_without(self, unit: Unit, words: str) -> bool:
        """Whether a statement stands though no row was found for ``words``: it denies them or
        leaves them open, or they only limit the rest ("the only one"), which has no row."""
        limit = only_limits(words) and len(words.split()) < len(unit.sentence.split())
        return limit or self.rules.by_nature(replace(unit, missing=words))

    def _asks_for_less(self, found: _Found) -> bool:
        """Whether the writer is asked for a wording without the part a reader objects to: it did
        not give one, may still be asked and may write the statement anew."""
        wrote, judged, one = found.wrote, found.look or found.read, found.unit.statement
        return (
            wrote is not None
            and (wrote.status == asked.WITHDRAWN or wrote.against)
            and judged is not None
            and judged.status == asked.NOT_IN_ENTRY
            and self.sent[found.unit.id] < _ASKED_AT_MOST
            and one.change == "anew"
            and not _required(self.report, one)
            and _key(one) not in self.broke
            and feeds_back()
            and self._objects_to_a_part(found.unit, judged.words, every=False)
        )

    def _unsettled(self, found: _Found) -> bool:
        """Whether a reader is to look at a statement after its writer's answers: at one whose row
        may not show all of it, and at one that would go and was not read before."""
        wrote, read = found.wrote, found.read
        if wrote is None or _key(found.unit.statement) in self.broke:
            return False
        if wrote.against:
            return True
        if read is not None or found.look is not None:
            return False
        if wrote.status == asked.WITHDRAWN:
            return True
        return (
            found.refused
            and bool(wrote.void)
            and (not self.rules.by_nature(found.unit) or finds_beside(found.unit.sentence))
        )

    async def _look(self, found: Sequence[_Found], call: str) -> None:
        """Have a reader judge ``found`` as they stand, or which of two wordings the record bears
        out, once, with more of the record: what it calls carried or no finding is settled by it,
        and the rest of what it says is kept. The first wording is not carried by it where a
        reader found no row for a part of that before."""
        if not found or self.stopped or self.reader is None:
            return
        try:
            quiet = copy.copy(self.reporter)
            quiet.ledger_reads = None
            units = [await asyncio.to_thread(self._with_more, self.reader, one) for one in found]
            said, _ = await self._ask(quiet, units, call)
        except Exception as exc:  # noqa: BLE001 — without it the statements stand as written
            logger.warning("statement check: the short reading failed (%s).", _fault(exc))
            self.faults[f"the reading failed: {type(exc).__name__}"] = None
            return
        for one in found:
            held = said[one.unit.id]
            missing = one.unit.missing
            if held.status == asked.TAKES_OLD and not (
                missing and self._objects_to_a_part(one.unit, missing, every=False)
            ):
                held = replace(held, status=asked.HOLDS)
            if not held.void and held.status in (asked.NO_FINDING, asked.HOLDS):
                one.read, one.look = held, None
            else:
                one.look = held

    def _with_more(self, reader: Reader, found: _Found) -> Unit:
        """The unit of ``found`` for a reader: without its writer's words, with the rows of the
        whole record not shown yet that are nearest to it and the whole of each object the writer
        named a row of. One written anew is shown with both wordings, and with the rows nearest to
        what they do not share."""
        unit, wrote = found.unit, found.wrote or asked.NOT_READ
        near = unit.sentence
        if wrote.anew:
            unit = unit.beside(wrote.text)
            near = _not_shared(unit.sentence, unit.rival) or near
        reading = _searched(reader, unit.reading, near) or unit.reading
        more = []
        for entry, row in wrote.named:
            held = self.rules.entries.entries.get(self.rules.holder(entry))
            whole = whole_object(row, str(getattr(held, "output", "") or ""))
            self.added -= 1
            if (named := reader.run.named_row(entry, whole or row, self.added)) is not None:
                more.append(named)
        rows = replace(reading.rows, found=(*more, *reading.rows.found))
        shown = ", ".join(dict.fromkeys(one.entry for one in more))
        says = f"Judge by the whole object shown of {shown}: a field may limit another."
        return replace(
            unit,
            reading=replace(reading, rows=rows),
            says=says if more else "",
            void="",
            warned="",
            after="",
        )

    async def _ask(
        self,
        reporter: Any,
        units: Sequence[Unit],
        call: str,
        *,
        by_section: bool = False,
        read: Callable[[Sequence[Unit], dict[str, Held]], Awaitable[Collection[str]]] | None = None,
        once: bool = False,
    ) -> tuple[dict[str, Held], Counter[str]]:
        """The answer held to each of ``units``, a void or missing one asked once more, and how
        often each was answered with what does not hold. A request answered for fewer than half of
        its statements is one that was not answered. ``read`` says which of the statements the
        writer lets stand without a row, and may not, need no second question. ``once`` asks the
        last time and nothing again."""
        prompt, name, check = {
            READING_CALL: (asked.READER_PROMPT, "answer", self.rules.reader),
            PAIR_CALL: (asked.PAIR_PROMPT, "answer", self.rules.chosen),
            QUESTION_CALL: (asked.WRITER_PROMPT, "decision", self.rules.writer),
        }[call]
        out = {unit.id: asked.NOT_READ for unit in units}
        refused: Counter[str] = Counter()
        todo = list(units)
        for retry in (True,) if once else (False, True):
            if retry and read is not None:
                stood = [unit for unit in todo if out[unit.id].status == asked.STANDS]
                settled = await read(stood, out) if stood and not self.stopped else ()
                todo = [unit for unit in todo if unit.id not in settled]
            if not todo or self.stopped:
                break
            requests = await asyncio.to_thread(self._packed, todo, len(prompt), by_section)
            self.requests[call] += len(requests)
            self.again += len(requests) if retry else 0
            if call == QUESTION_CALL:
                self.sent.update(unit.id for unit in todo)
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
                        last = self._last_request(unit) if held.void else ""
                    except Exception as exc:  # noqa: BLE001 — a fault stays with its statement
                        self._fails_on(unit.statement, exc)
                        continue
                    out[unit.id] = held
                    if held.void:
                        refused[unit.id] += bool(held.status)
                        unit.void = held.void
                        unit.warned = last if refused[unit.id] else ""
                        # A finding on an answer is asked where findings are fed back, an answer
                        # that could not be read in every mode (``validation.feedback``).
                        if said is None or feeds_back():
                            todo.append(self._with_rows_for(unit, held.seek))
        return out, refused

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
        self._keep_what_leads_in(ends, write)
        write.write(self.statements, self.topics)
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
                f"objects to ({why}); they stand as written."
            )
        if again:
            why = self._why(silent["not read again"])
            done.degradations.append(
                f"The statement check got no answer from a reader on {again} statements their "
                f"writer's answers did not settle ({why}); they stand as written."
            )
        if self.broke:
            done.degradations.append(
                f"The statement check failed on {counts['check failed']} statements "
                f"({', '.join(dict.fromkeys(self.broke.values()))}); they stand as written."
            )
        return done

    def _keep_what_leads_in(
        self, ends: list[tuple[Violation | None, str]], write: _Writing
    ) -> None:
        """Take back what leaves out a sentence that only opens a list or a paragraph of which
        something still stands: what it opens would hang without it."""
        after: dict[tuple[str, int], Statement] = {}
        for first, second in pairwise(self.statements):
            if first.place == second.place:
                after[_key(first)] = second
        # From the last to the first: what a sentence opens may open something itself.
        for at in reversed(range(len(ends))):
            one = self.found[at].unit.statement
            if ends[at][1] != "left out" or not leads_in(self.found[at].unit.sentence):
                continue
            following = after.get(_key(one))
            if following is None or not write.stands(following) or not _opens(one, following):
                continue
            write.drop(one)
            end = "stands, as it opens what follows it, though no row was found for it"
            ends[at] = _row(KEPT_CODE, one, end, answered=True), "stands without a row"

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
            if not read.citable:
                return self._nearest(one, read.entry, "the reading"), "stands without a row"
            entries = read.entries
            if wrote and wrote.status == asked.OTHER_ROW and wrote.citable and not wrote.void:
                # The reader bears its writer out: every row that shows a part of it is cited.
                entries = wrote.entries if read.entry in wrote.entries else entries
            by = "a reader of both wordings" if wrote and wrote.anew else "the reading"
            return self._named(one, entries, by, write)
        said = _said_by_the_check(read)
        if not found.open:
            # In a place that is never left out, or after the last call that could be made.
            if wrote is None:
                return _row(NOT_SETTLED_CODE, one, f"stands, its writer not asked: {said}"), (
                    "not answered"
                )
            if _fixed(one):
                end = f"stands as the judge decided it: {said}"
                return _row(NOT_SETTLED_CODE, one, end), "stands in a fixed place"
            end = "stands, not asked about, as it speaks of the judge's decision, of the report "
            end += "or of its analysis"
            if gives_advice(found.unit.sentence):
                end = "stands, not asked about, as it gives advice"
            return _row(KEPT_CODE, one, f"{end}: {said}"), "speaks of the report"
        if wrote is None or (wrote.void and not found.refused):
            end = f"stands, its writer gave no answer that could be used: {said}"
            return _row(NOT_SETTLED_CODE, one, end), "not answered"
        because = f"{said}; its writer: {safe_finding_value(wrote.why)!r}" if wrote.why else said
        if wrote.void:
            why = safe_finding_value(wrote.void, whole=True)
            because = f"{said}; its writer named no evidence that stands: {why}"
        if wrote.void or wrote.against or wrote.anew or wrote.status == asked.WITHDRAWN:
            return self._unsettled_ends(found, wrote, because, write)
        if wrote.status == asked.STANDS:
            return self._kept(one, because), "stands without a row"
        if not wrote.citable and not self._names(one, wrote.entry):
            return self._nearest(one, wrote.entry, "its writer"), "stands without a row"
        row, count = self._named(one, wrote.entries, "its writer", write)
        return row, f"{count} by its writer" if count == "entry named" else count

    def _unsettled_ends(
        self, found: _Found, wrote: Held, because: str, write: _Writing
    ) -> tuple[Violation | None, str]:
        """What follows where the writer's answers do not settle a statement: it goes, or gives
        way to the new sentence, only where a reader's answer says so, too."""
        one, unit = found.unit.statement, found.unit
        # In a reading every statement was read before its writer was asked, but no new wording.
        judged = found.look if wrote.anew else found.look or found.read
        if judged is not None and judged.status == asked.TAKES_NEW:
            because += f"; a reader of both wordings took it on {_said_by_the_check(judged)}"
            return self._written_anew(one, wrote, because, write)
        if _required(self.report, one):
            end = f"stands, since its row cannot stand without it: {because}"
            return _row(NOT_SETTLED_CODE, one, end), "stands in a fixed place"
        if judged is None or judged.void:
            if wrote.void and self.rules.by_nature(unit):
                return self._kept(one, because), "stands without a row"
            end = f"stands, since no reader answered whether the record carries it: {because}"
            return _row(NOT_SETTLED_CODE, one, end), "not read again"
        if found.look is not None:
            because += f"; a reader: {_said_by_the_check(judged)}"
        if judged.status == asked.OPEN:
            return _row(NOT_SETTLED_CODE, one, f"stands: {because}"), "open between two wordings"
        otherwise = judged.status == asked.OTHERWISE
        words = unit.sentence if judged.status == asked.NEITHER else judged.words
        part = "stands, though no row was found for a part of it, as "
        if judged.status == asked.TAKES_OLD:
            end = f"{part}a reader did not take the wording without that part: {because}"
            return _row(NOT_SETTLED_CODE, one, end), "a part without a row"
        if not otherwise and self._stands_without(unit, words):
            return self._kept(one, because), "stands without a row"
        if otherwise and wrote.status != asked.WITHDRAWN and self.rules.by_nature(unit):
            # The reader's word alone does not turn a denial its writer stands by.
            return self._kept(one, because), "stands without a row"
        if wrote.against:
            end = f"stands, since a reader does not bear out what its writer gave: {because}"
            return _row(NOT_SETTLED_CODE, one, end), "not settled by two"
        if judged.status == asked.NEITHER and unit.missing:
            # The reader who objected to a part alone did not object to the rest.
            words = unit.missing
            end = f"{part}a reader did not take the wording without that part: {because}"
        else:
            end = f"{part}its writer gave no wording without that part: {because}"
        if not otherwise and self._objects_to_a_part(unit, words):
            return _row(NOT_SETTLED_CODE, one, end), "a part without a row"
        write.leave_out(one)
        return _row(STATEMENT_LEFT_OUT_CODE, one, f"is left out: {because}"), "left out"

    def _kept(self, one: Statement, because: str) -> Violation:
        end = "stands without a row, as it denies something, leaves it open or speaks of "
        return _row(KEPT_CODE, one, f"{end}the report: {because}", answered=True)

    def _written_anew(
        self, one: Statement, wrote: Held, because: str, write: _Writing
    ) -> tuple[Violation, str]:
        new = asked.written_anew(one, wrote.text, wrote.entries)
        write.anew(one, new, wrote.entries, cut=wrote.status == asked.CUT)
        count = "corrected" if wrote.status == asked.CORRECTED else "cut"
        end = f"is written anew as {safe_finding_value(new)!r}: {because}"
        return _row(CHANGED_CODE, one, end, answered=True), count

    def _names(self, one: Statement, entry: str) -> bool:
        named = (*one.cites, *(one.of_record if one.kind == RECORD else ()))
        return entry in named or entry in {self.rules.holder(key) for key in named}

    def _nearest(self, one: Statement, entry: str, by: str) -> Violation:
        """The row of a denial for which the nearest row was given, which does not show it."""
        end = f"stands without a row, as it denies something; {by} gave the nearest row, of "
        end += f"{safe_finding_value(entry)}, which it does not cite"
        return _row(KEPT_CODE, one, end, answered=True)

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
    if read.status == asked.OTHERWISE:
        return f"{safe_finding_value(read.entry)} says otherwise"
    if read.status == asked.TAKES_NEW:
        return f"a row of {safe_finding_value(read.entry)}"
    if read.status == asked.TAKES_OLD:
        return f"the first wording, on a row of {safe_finding_value(read.entry)}"
    if read.status == asked.OPEN:
        return "the rows do not tell which of two wordings is right"
    if read.status == asked.NEITHER:
        return "no row bears out either wording"
    return f"no row was found for {safe_finding_value(read.words)!r}"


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


def _no_row_for(words: str, *, part: bool = False) -> str:
    """What the writer is told of the ``words`` a reader found no row for."""
    said = f"THE CHECK SAYS: no row found for: {asked.quoted(words)}"
    return f"{said}{_WITHOUT_IT}" if part else said


def _not_shared(first: str, second: str) -> str:
    """The words that stand in one of two texts alone."""
    texts = [text.split() for text in (first, second)]
    was, now = ({word.lower() for word in text} for text in texts)
    shared = was & now
    return " ".join(word for text in texts for word in text if word.lower() not in shared)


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


def _opens(one: Statement, following: Statement) -> bool:
    """Whether ``one`` stands before a list, or first in the paragraph ``following`` goes on."""
    if _LIST_ITEM.match(following.text) or _TABLE_ROW.match(following.text):
        return not (_LIST_ITEM.match(one.text) or _TABLE_ROW.match(one.text))
    begins = _paragraphs(one.stands_in.text if one.stands_in else "")
    at, then = (bisect_right(begins, two.start) for two in (one, following))
    return at == then and (at == 0 or begins[at - 1] == one.start)


def _fixed(one: Statement) -> bool:
    """Whether a statement is what the judge decided, or stands where nothing can be written:
    never asked about nor changed, only recorded."""
    return one.change == "neither" or one.place in ("attribution.family", "malware_category")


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


def _required(report: MalwareReport, one: Statement) -> bool:
    """Whether the statement is the cell its record is about, without which the row says
    nothing and the schema refuses it: a setting's value, a command's or a flag's name."""
    name, _, rest = one.place.partition(".")
    if name in ("commands", "cli_flags"):
        # The place is the description where the row has one.
        return not str(getattr(_record(report, one.place), "description", "") or "").strip()
    return (
        name == "configuration"
        or (name == "host_identifiers" and rest.endswith(".value"))
        or (name == "communications" and rest.endswith(".name"))
    )


class _Writing:
    """The changes of a report, collected and written once a place."""

    def __init__(
        self,
        report: MalwareReport,
        rules: Rules,
        fails_on: Callable[[Statement, Exception], None],
    ) -> None:
        self.report, self.rules, self.fails_on = report, rules, fails_on
        self.said: dict[str, dict[int, str]] = {}
        self.out: list[Statement] = []
        # The sentences that gained a citation, by the words they had.
        self.cited: dict[str, str] = {}
        # And those a part was cut out of.
        self.cut: dict[str, str] = {}
        # The sentences of a section and the steps written anew, by the words they had.
        self.new: dict[str, str] = {}
        self.listed: dict[tuple[str, int], tuple[Statement, Any, tuple[str, ...]]] = {}

    def drop(self, one: Statement) -> None:
        """Take back what was to be written of one statement."""
        self.said.get(one.place, {}).pop(one.number, None)
        self.out = [held for held in self.out if _key(held) != _key(one)]
        self.listed.pop(_key(one), None)
        for changed in (self.cited, self.cut, self.new):
            changed.pop(" ".join(one.text.split()), None)

    def _failed(self, held: Sequence[Statement], exc: Exception) -> None:
        """Keep a fault with the statements it left as they were: the one it came from, or those
        of its place that were to change, as a place is written whole."""
        for one in held:
            if len(held) == 1 or one.number in self.said.get(one.place, {}):
                self.fails_on(one, exc)
                self.drop(one)

    def leave_out(self, one: Statement) -> None:
        if one.change == "left out":
            self.out.append(one)
        else:
            self.said.setdefault(one.place, {})[one.number] = ""

    def anew(
        self, one: Statement, text: str, entries: Sequence[str] = (), *, cut: bool = False
    ) -> None:
        self.said.setdefault(one.place, {})[one.number] = text
        cited = cited_in(text)
        if more := [entry for entry in entries if entry not in cited]:
            self._list(one, more)
        if cut:
            self.cut[" ".join(one.text.split())] = text
        if text and (one.kind == SECTION or one.place.startswith("execution_flow.")):
            self.new[" ".join(one.text.split())] = text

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

    def stands(self, one: Statement) -> bool:
        """Whether a statement still stands after what was to be written."""
        out = one.change == "left out" and any(_key(held) == _key(one) for held in self.out)
        return not out and self.said.get(one.place, {}).get(one.number) != ""

    def write(self, statements: Iterable[Statement], topics: Collection[tuple[str, int]]) -> None:
        """Every change, each place once. The texts are worked out before the first is written. A
        place that cannot be written stands as it was, and any other failure puts the whole report
        back."""
        texts: list[tuple[list[Statement], Place, str, bool]] = []
        numbers: dict[str, set[int]] = {}
        for place, number in topics:
            numbers.setdefault(place, set()).add(number)
        for place, held in by_place(statements).items():
            said = self.said.get(place)
            stands_in = held[0].stands_in
            if not said or stands_in is None or stands_in.write is None:
                continue
            try:
                _with_what_opens_them(held, said, numbers.get(place, set()))
                left = any(one.states and said.get(one.number) != "" for one in held)
                text = written_back(stands_in, said) if left else ""
            except Exception as exc:  # noqa: BLE001 — a fault stays with its place
                self._failed(held, exc)
                continue
            texts.append((held, stands_in, text, left))
        before = self.report.model_copy(deep=True)
        try:
            self._put(texts)
        except Exception:
            for name in type(before).model_fields:
                setattr(self.report, name, getattr(before, name))
            raise

    def _put(self, texts: Iterable[tuple[list[Statement], Place, str, bool]]) -> None:
        for one in list(self.out):
            if one.stands_in is not None and one.stands_in.leave_out is not None:
                try:
                    one.stands_in.leave_out(one.text)
                except Exception as exc:  # noqa: BLE001 — a fault stays with its statement
                    self._failed([one], exc)
        for held, place, text, left in texts:
            if place.write is None:
                continue
            try:
                place.write(text)
                for one in held:
                    self._list_entries_of(one)
            except Exception as exc:  # noqa: BLE001 — a fault stays with its place
                place.write(place.text)
                self._failed(held, exc)
                continue
            if not left and place.kind == SECTION:
                # What a section left with nothing to say listed carries no sentence of it.
                rests_on = getattr(_record(self.report, place.id), "evidence_refs", None)
                if isinstance(rests_on, list):
                    rests_on.clear()
        # What is left are the statements that gain an entry and no other word.
        for one in [held[0] for held in self.listed.values()]:
            try:
                self._list_entries_of(one)
            except Exception as exc:  # noqa: BLE001 — a fault stays with its statement
                self._failed([one], exc)
        # A sentence a check marked is known by its words, so it is marked as it now reads.
        for row in self.report.flagged_statements:
            was = " ".join(row.sentence.split())
            if was in self.cut and not _cut_what_is_marked(row.label, was, self.cut[was]):
                row.sentence = self.cut[was]
            row.sentence = self.cited.get(was, row.sentence)
        self._mark_what_is_not_published()
        _without_empty_items(self.report)

    def _mark_what_is_not_published(self) -> None:
        """Mark each sentence of a section and each step written anew for the values in it this
        run does not publish, as the section's own answer was
        (``validation.unpublished_value_violations``)."""
        if not self.new:
            return
        try:
            from malspark.reporting.composer import _published_answers

            answers = _published_answers(self.report)
            texts = dict.fromkeys(self.new.values())
            found = [unpublished_value_violations({"text": text}, answers) for text in texts]
            said = {" ".join(text.split()) for text in texts}
            self.report.flagged_statements[:] = [
                row
                for row in self.report.flagged_statements
                if row.code != UNPUBLISHED_VALUE_CODE or " ".join(row.sentence.split()) not in said
            ]
            for violations in found:
                record_flagged_statements(self.report, violations)
        except Exception as exc:  # noqa: BLE001 — a mark is never worth a report
            logger.warning("statement check: new sentences were not marked (%s).", _fault(exc))

    def _list_entries_of(self, one: Statement) -> None:
        """Add the entry named for a statement to what its record lists, once."""
        if _key(one) in self.listed:
            _one, record, entries = self.listed[_key(one)]
            for entry in entries:
                _listed(record, entry)
            del self.listed[_key(one)]


def _cut_what_is_marked(label: str, old: str, new: str) -> bool:
    """Whether a cut took out what a check marked a sentence for: its label names words the first
    sentence holds and the new one does not. Where the label names none, nobody can tell."""
    said = " ".join(label.lower().split())
    return bool(said) and said in old.lower() and said not in new.lower()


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


def _with_what_opens_them(
    held: Sequence[Statement], said: dict[int, str], topics: Collection[int] = ()
) -> None:
    """Leave out, beside the statements ``said`` leaves out, each heading, lead-in, table head,
    code fence and opening topic (``topics``) of the place under which none is left."""
    text = held[0].stands_in.text if held[0].stands_in else ""
    begins = _paragraphs(text)
    paragraph = [bisect_right(begins, one.start) for one in held]
    standing = {
        at
        for at, one in zip(paragraph, held, strict=True)
        if one.states and one.number not in topics and said.get(one.number) != ""
    }
    for at, one in zip(paragraph, held, strict=True):
        if one.number in topics and at not in standing:
            said[one.number] = ""
    in_list: dict[int, bool] = {}
    for at, one in zip(paragraph, held, strict=True):
        opens = _LIST_ITEM.match(one.text) or _TABLE_ROW.match(one.text)
        in_list.setdefault(at, opens is not None)
    # Whether a list or a table, and what follows a heading, held a statement that stated
    # something, and whether one of them stays; read from the last to the first.
    listed, headed = _Under(), _Under()
    for at, one in zip(reversed(paragraph), reversed(held), strict=True):
        if one.states:
            stays = said.get(one.number) != ""
            listed = listed.and_one(stays) if in_list[at] else _Under()
            headed = headed.and_one(stays)
        elif _HEADING.match(one.text):
            if headed.emptied:
                said[one.number] = ""
            else:
                headed = _Under()
            listed = _Under()
        elif not _FENCE.match(one.text):
            if listed.emptied:
                said[one.number] = ""
            if not _TABLE_ROW.match(one.text):
                listed = _Under()
    fences = [n for n, one in enumerate(held) if not one.states and _FENCE.match(one.text)]
    for first, last in zip(fences[::2], fences[1::2], strict=False):
        inside = [one for one in held[first + 1 : last] if one.states]
        if inside and all(said.get(one.number) == "" for one in inside):
            said.update({one.number: "" for one in held[first : last + 1]})


@dataclass(frozen=True)
class _Under:
    """What stood under an opening line: whether any statement did, and whether one stays."""

    any: bool = False
    stays: bool = False

    def and_one(self, stays: bool) -> _Under:
        return _Under(True, self.stays or stays)

    @property
    def emptied(self) -> bool:
        return self.any and not self.stays


def _without_empty_items(report: MalwareReport) -> None:
    """The plain lists of the report without the items left empty."""
    ta = report.technical_analysis
    lists: list[Any] = [report.capabilities_narrative]
    lists += [channel.endpoints for channel in report.c2_channels]
    if ta is not None:
        lists.append(ta.shadow_copy_destruction)
        if ta.service_process_kill is not None:
            lists += [ta.service_process_kill.kill_list, ta.service_process_kill.white_list]
        if ta.ransom_note is not None:
            lists.append(ta.ransom_note.sections)
    for held in lists:
        if any(text == "" for text in held):
            held[:] = [text for text in held if text != ""]
