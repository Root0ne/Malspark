"""The list of open looks and the dropped values in one validation turn, and what a job keeps.

``agents.open_looks`` builds the list; this module decides, for one analyst and
one turn, whether it is put, reads what the answer says to it, and keeps the
record. :class:`JobLooks` is what stands between the turns of a job.

* **When.** At most :data:`~malspark.agents.open_looks.ASKED_AT_MOST` times an
  analyst and job: a bound on the question, never on the analyst's calls. After
  the first time only what the analyst opened or was handed since is listed; what
  stood open then and had no room, or no answer, is not asked again.
* **How it stands in the turn.** Where nothing but functions nobody opened is
  open, the question about those stays as it is. Otherwise that question is an
  item of this one. The dropped values, and a list of gaps alone, are asked
  beside another question and open no turn (``Violation.question_only``).
* **The answer in force.** A revision and a further turn write only what they
  change. What is compared, listed and settled is the answer that then stands:
  the claims in force with the revision merged into them, by the merge the
  revision node makes (``revision_merge.merge_revision``).
* **The answer.** ``A: declined: <reason>`` declines an item. Those lines are taken
  out before the claims are read, so none becomes part of a claim, and a letter in
  front of a claim's heading is taken off it.
* **The record** (:meth:`LooksTurn.record`) goes on the loop's budget row, whole
  for the job each time, so the last one of an analyst is the one to read. A
  process that takes the job up again begins from that row of the run's state
  (:func:`looks_of`), so the bound and what was asked hold for the job.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from malspark.agents.callees_question import UNREAD_CALLEES_CODE
from malspark.agents.claim_headings import (
    BEGUN_HEAD_RE,
    CLAIM_HEAD_RE,
    LINE_PREFIX,
    begins_a_claim,
)
from malspark.agents.open_looks import (
    ASKED_AT_MOST,
    DROPPED_SHOWN,
    FUNCTIONS,
    GAPS,
    OPEN_LOOKS_CODE,
    SANDBOX,
    TEXTS,
    VALUE_DROPPED_CODE,
    Item,
    OpenLooks,
    Said,
    _folded,
    masked_and_cut,
    open_looks_violation,
    quoted,
    said_by,
    telling,
)
from malspark.agents.own_code import functions_listed, of_the_sample
from malspark.analysis.program_map import program_map
from malspark.pipeline.claim_drops import _is_stated, _searched, subject_values
from malspark.pipeline.events import safe_finding_value
from malspark.pipeline.retry_merge import read_withdrawals
from malspark.pipeline.revision_merge import claims_left_unread_of, merge_revision
from malspark.pipeline.validation import (
    Violation,
    _askable,
    claim_block_indexes,
)
from malspark.schemas.evidence import ENTRY_ID_RE
from malspark.schemas.isr_models import AgentISR

# What became of an item, in the words of the record.
CLAIMED = "a claim states it"
OPENED = "it was opened"
DECLINED = "declined"
OPEN = "open"
# The part of a record only a later process reads: the run summary leaves it out.
RESUME = "resume"

# An earlier claim's wording is shown up to here.
_CLAIM_CHARS = 120

_ID = r"(?:[Vv]\d{1,2}|[A-Za-z]{1,2})"
# What an answer may write between a letter and its word: the item's place, in brackets or bare.
_PLACE = (
    r"(?:[ \t]{0,3}[-–—:,]?[ \t]{0,3}"
    r"(?:\([^()\n]{1,60}\)|\[[^\[\]\n]{1,60}\]|`?0x[0-9A-Fa-f]{1,16}`?))?"
)
_DECLINED_LINE = re.compile(
    r"^" + LINE_PREFIX + r"(?:\|[ \t*_`]{0,4})?(?:(?i:items?)[ \t]+)?"
    r"(?P<ids>"
    + _ID
    + r"(?:[ \t]*(?:,|&|and|to|-|–)[ \t]*"
    + _ID
    + r"){0,40})"
    + _PLACE
    + r"[ \t*_`]{0,4}[.:)\]|–—-][ \t.:)\]*_`|–—-]{0,6}(?i:declined)\b"
    r"[ \t.:,*_`|–—-]*(?P<reason>.*)$"
)
_RANGE = re.compile(r"(" + _ID + r")(?:[ \t]*(?:to|-|–)[ \t]*(" + _ID + r"))?")
# A line that speaks of one item in other words than a decline.
_LETTERED_LINE = re.compile(
    r"^"
    + LINE_PREFIX
    + r"(?:\|[ \t*_`]{0,4})?(?:(?i:items?)[ \t]+)?(?P<item>"
    + _ID
    + r")"
    + _PLACE
    + r"[ \t*_`]{0,4}[.:)\]|–—-][ \t.:)\]*_`|–—-]{0,6}(?P<said>\S.*)$"
)
_EVIDENCE_LINE = re.compile(r"^" + LINE_PREFIX + r"EVIDENCE\b")
_LETTERED_CLAIM = re.compile(
    r"^" + LINE_PREFIX + _ID + _PLACE + r"[.:)][ \t*_]*(?=[ \t>*_#]*CLAIM\b)", re.MULTILINE
)


@dataclass(frozen=True)
class Dropped:
    """A value an earlier wording of a claim stated and no claim of the answer in force does."""

    value: str
    written: str
    claim: str
    entry: str


@dataclass
class JobLooks:
    """What the turns of one analyst keep for one job."""

    job: str
    asked: int = 0
    # Everything the list was read from when it was put, and what it put: replaced
    # whole, since another analyst's thread reads the second.
    known: frozenset[str] = frozenset()
    put: frozenset[str] = frozenset()
    questions: list[dict[str, Any]] = field(default_factory=list)
    # The claims and findings the last turn left in force.
    in_force: Any = None
    waiting: list[Dropped] = field(default_factory=list)
    values: list[dict[str, Any]] = field(default_factory=list)
    not_run: str = ""
    # Items open at the last turn and not put, for whatever reason.
    not_put: int = 0


# A text a claim quotes, with spaces in it: a message, a command line.
_QUOTED_TEXT = re.compile(r"`([^`\n]{6,400})`|\"([^\"\n]{6,400})\"")


def _quoted_texts(claim: str) -> dict[str, str]:
    """``{text: text}`` of what ``claim`` quotes that holds a space and a word."""
    found = (m.group(1) or m.group(2) for m in _QUOTED_TEXT.finditer(claim))
    return {text: text for text in found if " " in text.strip() and telling(text)}


class _States:
    """Whether the claims in force state a value, a name or a text alike."""

    def __init__(self, texts: Sequence[str]) -> None:
        self._searched = _searched("\n".join(texts))
        self._said = Said(texts)

    def value(self, value: str) -> bool:
        return _is_stated(value, self._searched) or self._said.holds(value)


def lost_values(
    before: Any,
    after: Any,
    entry_text: Callable[[str], str],
    answer: str = "",
    withdrawn: Collection[int] = (),
) -> list[Dropped]:
    """The named values a claim of ``before`` states, its entry holds and ``after`` states nowhere.

    A name, a path, a host or a hash (``claim_drops.subject_values``) or a text the
    claim quotes, never a bare number. ``after`` is the answer that stands, claims
    carried forward included. A claim ``answer`` withdraws by the number it was
    written under, or whose place among the claims is in ``withdrawn``, was taken out
    with a reason and is passed over.
    """
    claims = list(getattr(before, "claims", None) or [])
    now = said_by(getattr(after, "claims", None) or (), getattr(after, "findings", None) or ())
    kept = set(now)
    changed = [
        (number, claim)
        for number, claim in zip(claim_block_indexes(claims), claims, strict=True)
        if str(claim.claim) not in kept
    ]
    if not changed:
        return []
    ranges = [(int(a), int(b)) for a, b, _reason in read_withdrawals(answer).claims]
    states = _States(now)
    texts: dict[str, str] = {}
    out: dict[str, Dropped] = {}
    for number, claim in changed:
        written = str(getattr(claim, "number", None) or "")
        named = int(written) if written.isdecimal() and len(written) < 9 else number + 1
        if number + 1 in withdrawn or any(first <= named <= last for first, last in ranges):
            continue
        cited = list(dict.fromkeys(ENTRY_ID_RE.findall(str(claim.evidence_ref or ""))))
        said = str(claim.claim)
        for value, written in {**_quoted_texts(said), **subject_values(said)}.items():
            if value in out or states.value(value):
                continue
            sought = _folded(written)
            for entry in cited:
                if entry not in texts:
                    texts[entry] = _folded(entry_text(entry))
                if sought and sought in texts[entry]:
                    out[value] = Dropped(value, written, str(claim.claim), entry)
                    break
    return list(out.values())


def value_dropped_violation(asked: Sequence[Dropped]) -> Violation | None:
    """The question about values a later wording left out, or ``None`` for none."""
    if not asked:
        return None
    lines = [
        f"V{number}. {quoted(d.written)} [{d.entry}], from the claim that read: "
        f"{quoted_claim(d.claim)}"
        for number, d in enumerate(asked, 1)
    ]
    return Violation(
        code=VALUE_DROPPED_CODE,
        message=(
            f"{len(asked)} value(s) an earlier wording of your claims stated, which the entry "
            "holds and no claim of your answer states now. Answer each in one line: state it in the "
            "claim it belongs to, or write its number, 'declined:' and why it is out, as in "
            "'V1: declined: read wrongly'. Nothing is put back for you."
        ),
        shown="\n".join(["", *lines]),
        advisory=True,
        question_only=True,
    )


def quoted_claim(text: str) -> str:
    """The analyst's own earlier wording, bounded and on one line."""
    return safe_finding_value(masked_and_cut(" ".join(text.split()), _CLAIM_CHARS))


def _numbered(item: str) -> tuple[str, int]:
    item = item.upper()
    if item[1:].isdigit():
        return "V", int(item[1:])
    number = 0
    for char in item:
        number = number * 26 + ord(char) - ord("A") + 1
    return "", number


def declined_in(text: str, items: Iterable[str]) -> tuple[str, dict[str, str]]:
    """``text`` without the lines that decline one of ``items``, and each one's reason.

    A line that names no item put stays where it is; of one that names others as
    well, the items put are read. The letter in front of a claim's heading goes.
    One pass over the lines.
    """
    known = {_numbered(item): item for item in items}
    reasons: dict[str, str] = {}
    left: list[str] = []
    for line in text.splitlines(keepends=True):
        found = _DECLINED_LINE.match(line.rstrip("\r\n"))
        named: list[str] = []
        if found is not None:
            for first, last in _RANGE.findall(found.group("ids")):
                (kind, low), (_, high) = _numbered(first), _numbered(last or first)
                high = min(high, low + len(known))
                named += [known[kind, n] for n in range(low, high + 1) if (kind, n) in known]
        if found is None or not named:
            left.append(line)
            continue
        reason = found.group("reason").rstrip(" \t|")
        for item in named:
            reasons.setdefault(item, safe_finding_value(reason) or "no reason given")
    return _LETTERED_CLAIM.sub("", "".join(left)), reasons


def said_of(text: str, items: Iterable[str]) -> dict[str, str]:
    """What ``text``, the declining lines taken out, says beside the letter of each of ``items``.

    A claim's own lines are left out, since a claim may letter its steps. It ends
    at ``---`` or at the first empty line below its EVIDENCE; where neither comes,
    nothing after its heading is read.
    """
    known = {_numbered(item): item for item in items}
    out: dict[str, str] = {}
    in_claim = cited = False
    for line in text.splitlines():
        if CLAIM_HEAD_RE.match(line) or BEGUN_HEAD_RE.match(line):
            in_claim, cited = True, False
        elif in_claim:
            bare = line.strip()
            cited = cited or _EVIDENCE_LINE.match(line) is not None
            in_claim = not (cited and not bare or bare.startswith("---"))
        if in_claim:
            continue
        found = _LETTERED_LINE.match(line)
        item = known.get(_numbered(found.group("item"))) if found is not None else None
        if found is not None and item is not None:
            out.setdefault(item, safe_finding_value(found.group("said").rstrip(" \t|*_")))
    return out


class LooksTurn:
    """The list's part of one validation turn. A failure asks nothing and costs no answer."""

    def __init__(
        self,
        state: JobLooks,
        isr: Any,
        looks: Callable[[JobLooks, Any], OpenLooks],
        entries: Callable[[], Sequence[Any]],
        pack: Sequence[Any],
        logger: Any,
        name: str,
        before: Any = None,
    ) -> None:
        """``looks`` builds the list for the state and the answer in force; ``before`` is the
        answer ``isr`` revises, ``None`` for one that revises none."""
        self.state = state
        self._isr, self._before = isr, before
        # What stands once ``isr`` does, and whether the list is all the turn asks about.
        self._answer, self._alone = isr, False
        # The question about functions nobody opened, where the list took its place.
        self._functions: Violation | None = None
        self._entries, self._pack = entries, pack
        self._logger, self._name = logger, name
        self._reasons: dict[str, str] = {}
        # What an answer said beside an item's letter without a claim or a decline.
        self._words: dict[str, str] = {}
        self._answers: list[str] = []
        self._put = False
        self._asked_values: list[Dropped] = []
        self.looks = self._never_raises(lambda: self._begin(looks), OpenLooks())

    def _never_raises(self, what: Callable[[], Any], otherwise: Any) -> Any:
        try:
            return what()
        except Exception as exc:  # noqa: BLE001 — a list never costs an answer
            self._logger.warning(
                "%s: the open looks were left out (%s).", self._name, type(exc).__name__
            )
            return otherwise

    def _in_force(self, candidate: Any) -> tuple[Any, frozenset[int]]:
        """The answer that stands where ``candidate`` is this turn's, and the places of the
        claims in force it withdraws: merged as the revision node merges it, by the text the
        analyst wrote before the turn."""
        if self._before is None:
            return candidate, frozenset()
        merge = merge_revision(
            self._before,
            candidate,
            str(getattr(self._isr, "answer_text", "") or ""),
            int(getattr(candidate, "revision_round", 0) or 0),
            claims_unread=claims_left_unread_of(candidate),
        )
        gone = frozenset(number for number, _sentence, _reason in merge.withdrawn)
        return (candidate if merge.merged is None else merge.merged), gone

    def _begin(self, build: Callable[[JobLooks, Any], OpenLooks]) -> OpenLooks:
        state = self.state
        # What a revision or a further turn left out of the answer it revises.
        self._answer, gone = self._in_force(self._isr)
        if self._before is not None:
            self._now_waiting(self._before, self._answer, withdrawn=gone)
        looks = build(state, self._answer)
        others = [item for item in looks.items if item.look.kind != FUNCTIONS]
        state.not_put = len(others) + len(looks.left_out)
        if state.asked >= ASKED_AT_MOST:
            return OpenLooks()
        if not others and not looks.left_out:
            state.known |= looks.seen
        # Functions nobody opened alone: the question about them stays as it is.
        return looks if others else OpenLooks(seen=looks.seen)

    def _now_waiting(
        self, before: Any, after: Any, answer: str = "", withdrawn: Collection[int] = ()
    ) -> None:
        def text_of(entry_id: str) -> str:
            for entry in (*self._pack, *self._entries()):
                if str(getattr(entry, "id", "") or "") == entry_id:
                    return str(getattr(entry, "output", "") or "")
            return ""

        settled = {v["value"] for v in self.state.values}
        held = {d.value: d for d in self.state.waiting}
        for dropped in lost_values(before, after, text_of, answer, withdrawn):
            if quoted(dropped.written) not in settled:
                held.setdefault(dropped.value, dropped)
        if held:
            states = _States(self._said_in(after))
            held = {value: d for value, d in held.items() if not states.value(value)}
        self.state.waiting = list(held.values())

    @staticmethod
    def _said_in(isr: Any) -> list[str]:
        return said_by(getattr(isr, "claims", None) or (), getattr(isr, "findings", None) or ())

    def joined(self, violations: Sequence[Violation]) -> list[Violation]:
        """``violations`` with the list, which takes the place of the question it holds."""
        question = open_looks_violation(self.looks)
        if question is None or question.question_only:
            return list(violations)
        at = next((i for i, v in enumerate(violations) if v.code == UNREAD_CALLEES_CODE), None)
        if at is None:
            return [*violations, question]
        self._functions = violations[at]
        return [*violations[:at], question, *violations[at + 1 :]]

    def for_the_record(self, violations: Sequence[Violation]) -> list[Violation]:
        """``violations`` as a turn that gave no answer records them.

        The list is an offer and no finding, and its own record says it was not put;
        the question about functions it held is a finding, as it is without the list.
        """
        out: list[Violation] = []
        for v in violations:
            if v.code != OPEN_LOOKS_CODE:
                out.append(v)
            elif self._functions is not None:
                out.append(self._functions)
        return out

    def beside(self, violations: Sequence[Violation]) -> list[Violation]:
        """``violations`` with what is asked only beside a question the turn asks anyway."""
        if not any(not v.question_only for v in _askable(violations)):
            return list(violations)
        gaps = open_looks_violation(self.looks)
        values = value_dropped_violation(self.state.waiting[:DROPPED_SHOWN])
        return [
            *violations,
            *([gaps] if gaps is not None and gaps.question_only else []),
            *([values] if values is not None else []),
        ]

    def without_tools(self, reason: str) -> None:
        """The turn cannot carry the analyst's tools: the list is not put, and why is kept."""
        self.state.not_run = reason
        self.looks = OpenLooks()

    def fed_back(self, violations: Sequence[Violation]) -> None:
        """The questions as they are sent."""
        state = self.state
        codes = {v.code for v in violations}
        self._alone = {v.code for v in violations if not v.question_only} == {OPEN_LOOKS_CODE}
        if OPEN_LOOKS_CODE in codes:
            self._put = True
            state.asked += 1
            state.not_run = ""
            state.known |= self.looks.seen
            state.put |= {
                item.look.key for item in self.looks.items if item.look.kind in (TEXTS, SANDBOX)
            }
            state.not_put = len(self.looks.left_out)
        if VALUE_DROPPED_CODE in codes:
            self._asked_values = state.waiting[:DROPPED_SHOWN]
            state.waiting = state.waiting[DROPPED_SHOWN:]

    def sent_without_what_stands_beside(self) -> None:
        """The question went out without the parts that only stand beside others."""
        self.state.waiting = [*self._asked_values, *self.state.waiting]
        self._asked_values = []
        if self._put and not self.looks.opens():
            self._put = False
            self.state.asked -= 1

    def read_answer(self, text: str) -> tuple[str, bool]:
        """An answer's text without the lines that decline, and whether it answers without a claim.

        It does where a line declines an item, and where the list was all the turn asked about:
        nothing to add is an answer to an offer. An answer that begins a claim or cites an entry
        beside that states something, so it is read as every other answer is.
        """
        # Read for what it withdraws, whatever the turn asked about.
        self._answers.append(text)
        if not self._put and not self._asked_values:
            return text, False
        items = [item.letter for item in self.looks.items] if self._put else []
        items += [f"V{n}" for n in range(1, len(self._asked_values) + 1)]
        left, reasons = declined_in(text, items)
        self._reasons.update(reasons)
        self._words.update(said_of(left, items))
        states = begins_a_claim(left) or ENTRY_ID_RE.search(left) is not None
        return left, (bool(reasons) or self._alone) and not states

    def settle(self, kept: Any) -> dict[str, Any]:
        """The record once the turn has settled on ``kept``; ``{}`` where there is nothing."""
        return dict(self._never_raises(lambda: self._settle(kept), {}))

    def _settle(self, kept: Any) -> dict[str, Any]:
        state = self.state
        if kept is not self._isr:
            self._answer, _gone = self._in_force(kept)
            self._now_waiting(self._isr, self._answer, "\n".join(self._answers))
        now = self._said_in(self._answer)
        if self._put:
            said = Said(now)
            read = self._read_now()
            state.questions.append(
                {
                    "asked": state.asked,
                    "items": [self._outcome(item, said, read) for item in self.looks.items],
                    "no_room": len(self.looks.left_out),
                }
            )
            self._put = False
        if self._asked_values:
            states = _States(now)
            for number, dropped in enumerate(self._asked_values, 1):
                reason = self._reasons.get(f"V{number}", "")
                outcome = CLAIMED if states.value(dropped.value) else OPEN
                if outcome == OPEN and reason:
                    outcome = DECLINED
                words = self._words.get(f"V{number}", "") if outcome == OPEN else ""
                state.values.append(
                    {
                        "value": quoted(dropped.written),
                        "entry": dropped.entry,
                        "outcome": outcome,
                        **({"reason": reason} if outcome == DECLINED else {}),
                        **({"said": words} if words else {}),
                    }
                )
            self._asked_values = []
        state.in_force = self._answer
        return self.record()

    def _read_now(self) -> frozenset[int]:
        """The functions a listing of the job holds whole by now, where an item needs it."""
        if not any(item.look.kind in (FUNCTIONS, GAPS) for item in self.looks.items):
            return frozenset()
        entries = of_the_sample(self._entries(), self._pack)
        return frozenset(functions_listed(program_map(self._pack), entries).whole)

    def _outcome(self, item: Item, said: Said, read: frozenset[int]) -> dict[str, Any]:
        look = item.look
        row: dict[str, Any] = {
            "item": item.letter,
            "kind": look.kind,
            "what": safe_finding_value(
                look.where
                if look.kind in (TEXTS, SANDBOX)
                else ", ".join(look.values[:12]) + (f" of {look.count}" if look.count > 12 else "")
            ),
            "count": look.count,
            "entries": list(look.entries),
        }
        if look.kind in (TEXTS, SANDBOX):
            # By the test that listed it, so no claim that stood when it was asked closes it.
            closed, how = look.held(said), CLAIMED
            stated = set(closed)
            still = [value for value in look.values if value not in stated]
            row["quoted"] = [quoted(value) for value in (still or look.values)[:2]]
        else:
            closed, how = [v for v in look.values if int(v, 16) in read], OPENED
        if item.letter in self._reasons:
            # Kept beside a claim too: it may speak of the values the claim leaves out.
            row["reason"] = self._reasons[item.letter]
        if closed:
            return {**row, "outcome": how, "closed": len(closed)}
        if "reason" in row:
            return {**row, "outcome": DECLINED}
        words = self._words.get(item.letter)
        return {**row, "outcome": OPEN, **({"said": words} if words else {})}

    def record(self) -> dict[str, Any]:
        """What the job holds of the list and of the dropped values, or ``{}`` for nothing."""
        state = self.state
        waiting = [{"value": quoted(d.written), "entry": d.entry} for d in state.waiting]
        held = {
            "questions": state.questions,
            "not_put": state.not_put,
            "not_run": state.not_run,
            "dropped_values": state.values,
            "dropped_not_asked": len(waiting),
            "dropped_waiting": waiting[:DROPPED_SHOWN],
        }
        found = {key: value for key, value in held.items() if value}
        if not found:
            return {}
        return {"asked_at_most": ASKED_AT_MOST, **found, RESUME: self._to_resume()}

    def _to_resume(self) -> dict[str, Any]:
        """What the record's other fields leave out and a later process needs."""
        state = self.state
        return {
            "known": sorted(state.known),
            "put": sorted(state.put),
            "waiting": [
                {
                    "value": safe_finding_value(d.value, whole=True),
                    "written": safe_finding_value(d.written, whole=True),
                    "claim": quoted_claim(d.claim),
                    "entry": d.entry,
                }
                for d in state.waiting
            ],
        }


def _of_the_run(agent: Any, channel: str) -> Mapping[str, Any]:
    """One channel of the run's state as ``agent`` was briefed with it, by analyst."""
    source = getattr(agent, "run_state_source", None)
    held = source.get(channel) if isinstance(source, Mapping) else None
    return held if isinstance(held, Mapping) else {}


def _stored(agent: Any) -> dict[str, dict[str, Any]]:
    """The last record of each of the run's analysts, by its name."""
    out: dict[str, dict[str, Any]] = {}
    for name, rows in _of_the_run(agent, "budget_records").items():
        for row in rows if isinstance(rows, Sequence) else ():
            if isinstance(row, Mapping) and isinstance(row.get("open_looks"), Mapping):
                out[str(name)] = dict(row["open_looks"])
    return out


def _begun(job: str, record: Mapping[str, Any]) -> JobLooks:
    """The state ``record`` was written from."""
    kept = record.get(RESUME) or {}
    questions = [dict(row) for row in record.get("questions") or ()]
    return JobLooks(
        job,
        asked=len(questions),
        known=frozenset(kept.get("known") or ()),
        put=frozenset(kept.get("put") or ()),
        questions=questions,
        waiting=[Dropped(**row) for row in kept.get("waiting") or ()],
        values=[dict(row) for row in record.get("dropped_values") or ()],
        not_run=str(record.get("not_run") or ""),
        not_put=int(record.get("not_put") or 0),
    )


def looks_of(agent: Any, job: str) -> JobLooks:
    """What ``agent`` keeps for ``job``: begun from the run's last record of it, where a process
    before this one wrote one, when the job has changed."""
    state = getattr(agent, "_job_looks", None)
    if not isinstance(state, JobLooks) or state.job != job:
        record = _stored(agent).get(str(getattr(agent, "name", "")), {})
        try:
            state = _begun(job, record)
        except (AttributeError, TypeError, ValueError):  # a record of another shape
            state = JobLooks(job)
        agent._job_looks = state
    return state


def answer_revised(agent: Any, state: JobLooks) -> Any:
    """The answer in force a revision of ``agent`` is merged into: the run's, as it was briefed
    with it, else the one its last turn left. ``None`` where the answer checked revises none."""
    if not getattr(agent, "_revises_its_answer", False):
        return None
    held = _of_the_run(agent, "isr_reports").get(getattr(agent, "name", ""))
    if isinstance(held, Mapping):
        try:
            held = AgentISR.model_validate(dict(held))
        except ValueError:  # an answer of another shape is not one to merge into
            held = None
    return state.in_force if held is None else held


def claims_of_the_others(
    agent: Any, others: Iterable[Any], job: str, own: bool = False
) -> list[str]:
    """What the job's other analysts state: from the answers ``agent`` was briefed with and,
    for one of the same stage, from what it has answered up to now. ``own``: with what
    ``agent`` itself has in force, beside an answer that does not revise it."""
    out: list[str] = []
    for name, isr in _of_the_run(agent, "isr_reports").items():
        if own or name != getattr(agent, "name", ""):
            read = (
                isr.get
                if isinstance(isr, Mapping)
                else lambda key, isr=isr: getattr(isr, key, None)
            )
            out += said_by(read("claims") or (), read("findings") or ())
    for other in others:
        if getattr(other, "_function_map_job", "") == job:
            out += said_by(list(getattr(other, "_function_map_claims", None) or ()))
    return out


def put_to_the_others(agent: Any, others: Iterable[Any], job: str) -> frozenset[str]:
    """The items the job's other analysts were asked about already, in this process or before."""
    states = (getattr(other, "_job_looks", None) for other in others)
    put = [s.put for s in states if isinstance(s, JobLooks) and s.job == job]
    for name, record in _stored(agent).items():
        kept = record.get(RESUME)
        if name != getattr(agent, "name", "") and isinstance(kept, Mapping):
            put.append(frozenset(kept.get("put") or ()))
    return frozenset().union(*put)
