"""The rows of a run's entries a reader needs to judge one statement of its report.

:class:`RunRows` reads every entry of the run once into rows and says for a statement
(``reporting.statements``) what to put beside it, in :class:`StatementRows`:

- the entries named for it (cited by it, listed on its record, cited in its paragraph): a
  short one whole, of a longer one its head (the totals and the lengths of its lists) and the
  rows nearest to the statement, with a line saying what is left out;
- the claims in force nearest to it with their entries: a claim shows where to look and proves
  nothing;
- the nearest rows of every other entry of the run, more of them where it has no entry at all.

Nearest is measured by the words two texts share, a word weighing more the fewer rows of the run
hold it, so no list of common words and no tool's or field's name is read. The rarest words are
looked for first, and in a very large run those most rows hold are not looked for in the entries
nothing beside the statement names (:data:`_WALKED`). A row is shown with the place it stands at
in its answer, which may say the opposite of the row alone ("not_found"), and what is not shown
is counted. In a run of more than one detonation an entry read of one says which, wherever it is
shown: it is never left out for speaking of another than the statement. Every text of an entry
is data: quoted and escaped as the pack writes a sample's text, with no ledger id in it
readable as a citation. Nothing here asks a model or changes a report.
"""

from __future__ import annotations

import heapq
import json
import math
import re
from array import array
from bisect import bisect_left
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from itertools import zip_longest
from typing import TYPE_CHECKING, Any, Literal

from malspark.agents.tool_fence import quoted_value
from malspark.analysis.detonation_reads import later_detonation_name, own_detonation_read
from malspark.analysis.sandbox_sections import split_qualifier
from malspark.pipeline.events import safe_finding_value
from malspark.reporting.entry_fields import _answer
from malspark.reporting.statements import RECORD, Statement, cited_in
from malspark.schemas.evidence import ENTRY_ID_RE
from malspark.utils.written_forms import ids_written_out

if TYPE_CHECKING:
    from malspark.pipeline.validation import EntryTexts
    from malspark.reporting.models import ClaimInForceRow

# An entry this short is shown whole.
WHOLE_CHARS = 8_000
# The characters of rows shown of a longer one, and of one only a claim cites.
ROWS_CHARS = 6_000
CLAIM_ROWS_CHARS = 3_000
# The characters of its head.
HEAD_CHARS = 500
# The claims shown, and the rows of the other entries: for a statement with an entry to rest
# on, and for one with none.
CLAIMS = 6
LEDGER_ROWS = 12
LEDGER_ROWS_ALONE = 40
# The characters of entries one statement is given at most; the entries left out are named.
ROOM = 200_000
# A row, and a text's lines taken together as one.
_ROW_CHARS = 600
_LINES_CHARS = 300
# How far a long line's next piece reaches back, so a value at the cut stands whole in one.
_OVERLAP = 60
# The characters of one entry read into rows.
_READ_CHARS = 4_000_000
# The rows of the whole run walked for one statement's words, the rarest first: the words left,
# which the most rows hold, are not looked for, and named. A run of ordinary size never comes to it.
_WALKED = 60_000
_WORDS_NAMED = 10
# The characters of one key in a row's place, and of the place as shown.
_KEY_CHARS = 120
_PLACE_CHARS = 300
_CUT = "[…]"
# How deep an answer is read as rows; what stands deeper is read as text.
_DEEPEST = 12

_WORD = re.compile(r"[^\W_]+(?:_+[^\W_]+)*")
_WORD_PART = re.compile(r"[A-Z]?[a-z]{3,}|[A-Z]{3,}")
_ADDRESS = re.compile(r"(?:.*_)?(?:0x)?0*([0-9a-f]{4,})")
_GROUPED = re.compile(r"\d{1,3}(?:,\d{3})+")
# The digits an address is known by whatever base it is written from.
_ADDRESS_TAIL = 5
_PART_CHARS = 6
_WORD_CHARS = 64
_KNOWN = 100_000

Why = Literal["the statement", "its record", "its paragraph", "a claim"]


# ---------------------------------------------------------------------------
# Words
# ---------------------------------------------------------------------------


def _forms(word: str) -> tuple[str, ...]:
    """What one word is found by: itself, the parts of a joined name, and for a number or an
    address its last hex digits, so ``FUN_00401c68``, ``0x1c68`` and ``7272`` meet."""
    low = word.lower()[:_WORD_CHARS]
    if len(low) < 2:
        return ()
    out = {low}
    if len(word) <= _WORD_CHARS:
        out.update(part.lower()[:_PART_CHARS] for part in _WORD_PART.findall(word))
        if low.isascii() and any(ch.isdigit() for ch in low):
            if (found := _ADDRESS.fullmatch(low)) is not None:
                out.add("#" + found.group(1)[-_ADDRESS_TAIL:])
            if low.isdigit() and 10 <= int(low) < 2**64:
                out.add("#" + f"{int(low):x}"[-_ADDRESS_TAIL:])
    return tuple(out)


@dataclass
class _Words:
    """The words of texts, each word's forms worked out once and :data:`_KNOWN` of them kept."""

    known: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def of(self, text: str) -> set[str]:
        found: set[str] = set()
        if len(self.known) > _KNOWN:
            self.known.clear()
        for word in set(_WORD.findall(text)):
            forms = self.known.get(word)
            if forms is None:
                forms = self.known[word] = _forms(word)
            found.update(forms)
        return found

    def asked(self, text: str) -> set[str]:
        """The words of a statement: a grouped number ("240,594") read as one as well."""
        joined = [match.group(0).replace(",", "") for match in _GROUPED.finditer(text)]
        return self.of(text) | self.of(" ".join(joined))


# ---------------------------------------------------------------------------
# An entry as rows
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Row:
    """One row of an entry: where in the answer it stands (the keys and places down to it), and
    its text as answered."""

    at: str
    text: str


def _dumped(node: Any) -> str:
    try:
        return json.dumps(node, ensure_ascii=False, default=str)
    except (RecursionError, ValueError):
        return ""


def _parsed(text: str) -> Any:
    """The object or the list ``text`` writes, ``None`` for any other text."""
    if not text.lstrip().startswith(("{", "[")):
        return None
    try:
        return json.loads(text)
    except (RecursionError, ValueError):
        return None


def _short(node: Any) -> str | None:
    """``node`` as JSON where that is one row's length, read no further than it takes to say."""
    left = _ROW_CHARS
    stack = [node]
    while stack:
        one = stack.pop()
        if isinstance(one, dict):
            left -= 2 + 4 * len(one)
            if left < 0:
                return None
            stack.extend(one)
            stack.extend(one.values())
        elif isinstance(one, (list, tuple)):
            left -= 2 + len(one)
            if left < 0:
                return None
            stack.extend(one)
        else:
            left -= len(one) if isinstance(one, str) else 1
        if left < 0:
            return None
    said = _dumped(node)
    return said if said and len(said) <= _ROW_CHARS else None


def _under(at: str, key: Any) -> str:
    """The place of what ``key`` holds at ``at`` ("answer > not_found"), in no path's form: a
    path is shortened where it is shown. A long key is cut: every row below bears it."""
    said = str(key) or '""'
    if len(said) > _KEY_CHARS:
        said = said[:_KEY_CHARS] + _CUT
    return f"{at} > {said}" if at else said


def _of_text(text: str, at: str) -> Iterator[Row]:
    """A text's lines, short ones taken together, a long one in pieces."""
    held: list[str] = []
    size = 0
    for line in text.split("\n"):
        begin = 0
        while len(line) - begin > _ROW_CHARS:
            yield Row(at, line[begin : begin + _ROW_CHARS])
            begin += _ROW_CHARS - _OVERLAP
        line = line[begin:]
        if held and size + len(line) > _LINES_CHARS:
            yield Row(at, "\n".join(held))
            held, size = [], 0
        held.append(line)
        size += len(line) + 1
    if any(line.strip() for line in held):
        yield Row(at, "\n".join(held))


def _of_fields(plain: dict[str, Any], at: str) -> Iterator[Row]:
    """The plain fields of an object longer than one row: a long one in rows of its own under
    its key, the short ones between two of them together, each after its key."""
    held: dict[str, Any] = {}
    size = 0
    for key, value in plain.items():
        pair = _dumped({key: value})
        if held and size + len(pair) > _LINES_CHARS:
            yield Row(at, _dumped(held))
            held, size = {}, 0
        if len(pair) <= _LINES_CHARS:
            held[key] = value
            size += len(pair)
        elif len(key) <= _KEY_CHARS:
            yield from _of_text(str(value), _under(at, key))
        else:
            # The place bears the key cut, so the key is read as text too.
            yield from _of_text(pair, _under(at, key))
    if held:
        yield Row(at, _dumped(held))


def _of_json(node: Any, head: list[str], at: str = "", depth: int = 0) -> Iterator[Row]:
    """The rows of an answer: an object or a list of one row's length is one, a longer one is
    its plain fields and then what it holds, no field without its key. The plain fields and the
    lengths of the lists near its top go to ``head``."""
    if at and (said := _short(node)) is not None:
        yield Row(at, said)
        return
    if depth > _DEEPEST:
        yield from _of_text(_dumped(node), at)
    elif isinstance(node, dict):
        plain: dict[str, Any] = {}
        deep: list[tuple[str, Any]] = []
        for key, value in node.items():
            if (value and isinstance(value, (dict, list))) or len(str(value)) > _ROW_CHARS:
                deep.append((str(key), value))
            else:
                plain[str(key)] = value
        if plain:
            said = _dumped(plain)
            if depth <= 1:
                head.append(f"{at} {said}".strip())
            if len(said) <= _ROW_CHARS:
                yield Row(at, said)
            else:
                yield from _of_fields(plain, at)
        for key, value in deep:
            if isinstance(value, list) and depth <= 1:
                head.append(f"{_under(at, key)} holds {len(value)}")
            yield from _of_json(value, head, _under(at, key), depth + 1)
    elif isinstance(node, list):
        if not at:
            head.append(f"a list of {len(node)}")
        plain_items: list[str] = []
        size = 0
        for number, value in enumerate(node):
            if isinstance(value, (dict, list)) or len(str(value)) > _ROW_CHARS:
                yield from _of_json(value, head, f"{at}[{number}]", depth + 1)
                continue
            plain_items.append(str(value))
            size += len(plain_items[-1]) + 2
            if size > _LINES_CHARS:
                yield Row(at, ", ".join(plain_items))
                plain_items, size = [], 0
        if plain_items:
            yield Row(at, ", ".join(plain_items))
    else:
        yield from _of_text(str(node), at)


@dataclass(frozen=True)
class _Read:
    """One entry read: the text it answered, its head, and which rows of the run are its own."""

    text: str
    head: str
    first: int
    last: int
    # Whether the entry was read to its end (:data:`_READ_CHARS`).
    to_its_end: bool


# ---------------------------------------------------------------------------
# What a reader is given
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ShownEntry:
    """One entry as it is shown: what named it, its text, and what is left out of it."""

    entry: str
    why: Why
    text: str
    whole: bool
    left_out: str = ""
    # The detonation it was read of, "" for an entry of none and in a run of one.
    detonation: str = ""
    # The parts of an excerpt, for a text several statements share: its head and its rows, as
    # quoted in ``text``, each row under its number in the run.
    head: str = ""
    rows: tuple[tuple[int, str], ...] = ()
    # Its rows in all, what is to be said of it whatever is shown, and its place in the run.
    rows_in_all: int = 0
    remark: str = ""
    order: int = -1

    def lines(self) -> str:
        said = f"ENTRY {self.entry} (named by {self.why}{_of_detonation(self.detonation)})"
        shown = "whole" if self.whole else "excerpts, each after its place in the answer"
        said += f", {shown}:\n{self.text}"
        return said + (f"\n({self.left_out})" if self.left_out else "")


@dataclass(frozen=True)
class FoundRow:
    """One row of an entry nothing beside the statement names."""

    entry: str
    # The row after the place it stands at, both quoted.
    text: str
    detonation: str = ""
    failed: bool = False
    # Its number in the run, the rows of its entry in all, and that entry's place in the run.
    number: int = -1
    rows_in_all: int = 0
    order: int = -1

    def lines(self) -> str:
        said = f"ROW of {self.entry}{_of_detonation(self.detonation)}"
        return f"{said}{' (its call failed)' if self.failed else ''}: {self.text}"


@dataclass(frozen=True)
class NearClaim:
    """A claim in force that speaks of the same: where to look, never what proves."""

    text: str
    entries: tuple[str, ...]

    def lines(self) -> str:
        named = f" (cites {', '.join(self.entries)})" if self.entries else ""
        return f"CLAIM{named}: {self.text}"


@dataclass(frozen=True)
class StatementRows:
    """All a reader is given beside one statement, and what of it is not shown: the entries
    there was no room for, and how many claims and rows of other entries share a word with the
    statement in all."""

    entries: tuple[ShownEntry, ...] = ()
    claims: tuple[NearClaim, ...] = ()
    found: tuple[FoundRow, ...] = ()
    not_shown: tuple[str, ...] = ()
    # Ids it cites that name no entry of the run and no item whose text can be read.
    not_read: tuple[str, ...] = ()
    claims_near: int = 0
    rows_near: int = 0
    # Words of the statement no row of the other entries was looked for by, and the rows the
    # rarest of them has. The entries shown are read by every word.
    not_looked_for: tuple[str, ...] = ()
    held_by: int = 0
    rows_in_all: int = 0

    def text(self) -> str:
        said = [one.lines() for one in self.entries]
        said += [one.lines() for one in self.claims]
        said += [one.lines() for one in self.found]
        return "\n".join([*said, *self.notes()])

    def notes(self) -> list[str]:
        """What is not shown, a line each."""
        said: list[str] = []
        if self.claims_near > len(self.claims):
            said.append(
                f"({len(self.claims)} of {self.claims_near} claims sharing a word with the "
                "statement are shown, those nearest to it)"
            )
        if self.rows_near > len(self.found):
            said.append(
                f"({len(self.found)} of {self.rows_near} rows of other entries sharing a word "
                "with the statement are shown, those nearest to it)"
            )
        if self.not_looked_for:
            named = ", ".join(self.not_looked_for[:_WORDS_NAMED])
            more = len(self.not_looked_for) - _WORDS_NAMED
            named += f" and {more} more" if more > 0 else ""
            said.append(
                "(Not looked for in the other entries, each standing in "
                f"{self.held_by} or more of the run's {self.rows_in_all} rows: {named}. "
                "A row sharing only these words with the statement is not counted here.)"
            )
        if self.not_shown:
            said.append(f"Not shown, for want of room: {', '.join(self.not_shown)}.")
        if self.not_read:
            said.append(f"Cited, and not to be read here: {', '.join(self.not_read)}.")
        return said


def _of_detonation(name: str) -> str:
    return f", read of {name}" if name else ""


def _quoted(text: str) -> str:
    """A text of an entry as a reader sees it: one line, quoted and escaped as the pack writes
    a sample's text, a ledger id in it written out."""
    return ids_written_out(quoted_value(safe_finding_value(text, whole=True)))


def detonation_read(entry: Any, several: bool) -> str:
    """The detonation an entry was read of, in words: "" for an entry of none, and for the
    job's own where the run has not ``several``."""
    if name := later_detonation_name(entry):
        return f"detonation {name}"
    return "the job's own detonation" if several and own_detonation_read(entry) else ""


@dataclass
class RunRows:
    """The entries of a run as rows, with what is needed to find the ones near a statement."""

    entries: EntryTexts
    claims: Sequence[ClaimInForceRow] = ()
    _words: _Words = field(default_factory=_Words, repr=False)
    _rows: list[Row] = field(default_factory=list, repr=False)
    # The entry each row is of, and how much its length takes from what it shares.
    _of: list[str] = field(default_factory=list, repr=False)
    _long: list[float] = field(default_factory=list, repr=False)
    _read: dict[str, _Read] = field(default_factory=dict, repr=False)
    # The rows holding each word (:meth:`_rows_with`): most words stand in one, kept as it is.
    _holding: dict[str, int | array[int]] = field(default_factory=dict, repr=False)
    # Whether the run read a further detonation than the job's own.
    _later: bool = field(default=False, repr=False)
    _claim_words: list[set[str]] = field(default_factory=list, repr=False)
    # The texts quoted for a reader so far, by entry and by row.
    _quotes: dict[str | int, str] = field(default_factory=dict, repr=False)

    @classmethod
    def of(cls, entries: EntryTexts, claims: Iterable[ClaimInForceRow] = ()) -> RunRows:
        """The run read once. A repeat of an answer is the answer's first entry's."""
        run = cls(entries, tuple(claims))
        for key, entry in entries.entries.items():
            if (entries.holder_of.get(key) or key) == key:
                run._add(key, entry)
        run._later = any(later_detonation_name(entry) for entry in entries.entries.values())
        run._claim_words = [run._words.asked(str(claim.claim)) for claim in run.claims]
        return run

    def _add(self, key: str, entry: Any) -> None:
        output = str(getattr(entry, "output", "") or "")
        # The rows are of the text the entry answered with, in its order: it is what a reader's
        # answer is held to. The stored fields are read only where there is no text.
        data = _parsed(output) if output else _answer(entry)
        if not output and data is not None:
            output = _dumped(data)
        error = str(getattr(entry, "error", "") or "")
        if error and error not in output:
            output = f"{output}\n{error}".strip()
        head: list[str] = []
        rows = _of_text(output, "") if data is None else _of_json(data, head)
        first, size = len(self._rows), 0
        for row in rows:
            if size > _READ_CHARS:
                break
            size += len(row.text)
            words = self._words.of(f"{row.at} {row.text}")
            number = len(self._rows)
            for word in words:
                held = self._holding.setdefault(word, number)
                if isinstance(held, array):
                    held.append(number)
                elif held != number:
                    self._holding[word] = array("I", (held, number))
            self._rows.append(row)
            self._of.append(key)
            self._long.append(1 + len(words) / 60)
        self._read[key] = _Read(
            output, "; ".join(head)[:HEAD_CHARS], first, len(self._rows), size <= _READ_CHARS
        )

    # -- nearness ----------------------------------------------------------

    def _rows_with(self, word: str) -> Sequence[int]:
        held = self._holding.get(word, ())
        return (held,) if isinstance(held, int) else held

    def _weight(self, word: str) -> float:
        return math.log((len(self._rows) + 1) / (len(self._rows_with(word)) + 0.5))

    def _looked_for(self, words: Iterable[str]) -> tuple[list[str], list[str]]:
        """Those of ``words`` whose rows are walked, the rarest first and :data:`_WALKED` rows
        in all, and those left."""
        held = sorted((len(self._rows_with(word)), word) for word in words if word in self._holding)
        walked = 0
        for at, (rows, _word) in enumerate(held):
            walked += rows
            if walked > _WALKED:
                return [word for _, word in held[:at]], [word for _, word in held[at:]]
        return [word for _, word in held], []

    def _near(self, words: Iterable[str]) -> dict[int, float]:
        """How near each row is to ``words``: the weights of those it holds, over its length."""
        shared: dict[int, float] = {}
        for word in words:
            if (weight := self._weight(word)) > 0:
                for row in self._rows_with(word):
                    shared[row] = shared.get(row, 0.0) + weight
        return {row: weight / self._long[row] for row, weight in shared.items()}

    def _near_in(self, words: Iterable[str], keys: Iterable[str]) -> dict[int, float]:
        """:meth:`_near` over the rows of the entries ``keys`` alone, by every word: a word's
        rows are in order, so an entry's are found without walking the others."""
        spans = [(self._read[key].first, self._read[key].last) for key in keys]
        shared: dict[int, float] = {}
        for word in sorted(words):
            held = self._rows_with(word)
            if not held or (weight := self._weight(word)) <= 0:
                continue
            for first, last in spans:
                for at in range(bisect_left(held, first), len(held)):
                    if (row := held[at]) >= last:
                        break
                    shared[row] = shared.get(row, 0.0) + weight
        return {row: weight / self._long[row] for row, weight in shared.items()}

    def _near_claims(self, words: set[str]) -> tuple[list[ClaimInForceRow], int]:
        """The claims nearest to ``words``, and how many share one of them."""
        scored = [
            (sum(self._weight(word) for word in sorted(words & held)) / (1 + len(held) / 60), -at)
            for at, held in enumerate(self._claim_words)
        ]
        near = [one for one in scored if one[0] > 0]
        return [self.claims[-at] for _score, at in sorted(near, reverse=True)[:CLAIMS]], len(near)

    # -- one statement -----------------------------------------------------

    def beside(self, statement: Statement) -> StatementRows:
        """What to put beside ``statement``."""
        own: dict[str, Why] = {}
        items: dict[str, Why] = {}
        not_read: list[str] = []
        of_record = statement.of_record if statement.kind == RECORD else ()
        named: tuple[tuple[Why, tuple[str, ...]], ...] = (
            ("the statement", statement.cites),
            ("its record", of_record),
            ("its paragraph", statement.of_paragraph),
        )
        for why, ids in named:
            for one in ids:
                if (key := self._key(one)) is not None:
                    own.setdefault(key, why)
                elif self._item(one) is not None:
                    items.setdefault(one, why)
                elif one not in not_read:
                    not_read.append(one)
        said = self._words.asked(f"{statement.subject} {statement.text}")
        looked_for, left = self._looked_for(said)
        near = self._near(looked_for)
        claims, claims_near = self._near_claims(said)
        shown: dict[str, Why] = dict(own)
        for claim in claims:
            for one in cited_in(claim.evidence_ref):
                if (key := self._key(one)) is not None:
                    shown.setdefault(key, "a claim")
        # An entry shown whole needs no row of it.
        cut = [key for key in shown if len(self._read[key].text) > WHOLE_CHARS]
        before = self._words.asked(statement.before) if own else set()
        by_entry = self._nearest_in(cut, said, before)
        nearest_to = "the statement" + (" and the sentence before it" if before - said else "")
        out: list[ShownEntry] = []
        not_shown: list[str] = []
        used = 0
        for key, why in (*items.items(), *shown.items()):
            entry = (
                self._show_item(key, why)
                if key in items
                else self._show(key, why, by_entry.get(key, ()), nearest_to)
            )
            if used and used + len(entry.text) > ROOM:
                not_shown.append(key)
                continue
            used += len(entry.text)
            out.append(entry)
        rest = [(score, -row) for row, score in near.items() if self._of[row] not in shown]
        most = LEDGER_ROWS if own or items else LEDGER_ROWS_ALONE
        return StatementRows(
            entries=tuple(out),
            claims=tuple(
                NearClaim(
                    _quoted(claim.claim),
                    tuple(m.lower() for m in ENTRY_ID_RE.findall(claim.evidence_ref)),
                )
                for claim in claims
            ),
            found=tuple(self._found(-row) for _score, row in heapq.nlargest(most, rest)),
            not_shown=tuple(not_shown),
            not_read=tuple(not_read),
            claims_near=claims_near,
            rows_near=len(rest),
            # A form made to find a number in another base is no word of the statement.
            not_looked_for=tuple(word for word in left if not word.startswith("#")),
            held_by=len(self._rows_with(left[0])) if left else 0,
            rows_in_all=len(self._rows),
        )

    def _nearest_in(
        self, keys: Sequence[str], said: set[str], before: set[str]
    ) -> dict[str, list[int]]:
        """The rows of each of ``keys``, the nearest first: in turn one nearest to the
        statement's words and those of the sentence before it, and one to the statement's own,
        so the sentence before it never takes all the room."""
        orders = [self._near_in(said, keys)]
        if before - said:
            orders.insert(0, self._near_in(said | before, keys))
        ranked: list[dict[str, list[int]]] = []
        for near in orders:
            ranked.append({key: [] for key in keys})
            for row in sorted(near, key=lambda row: (-near[row], row)):
                ranked[-1][self._of[row]].append(row)
        return {
            key: list(
                dict.fromkeys(
                    row
                    for rows in zip_longest(*(order[key] for order in ranked))
                    for row in rows
                    if row is not None
                )
            )
            for key in keys
        }

    def _key(self, one: str) -> str | None:
        """The entry an id is read in: itself, the first with its answer, ``None`` for an id
        that is no entry of this run."""
        low = one.lower()
        key = self.entries.holder_of.get(low) or low
        return key if key in self._read else None

    def _quote(self, at: str | int, text: str) -> str:
        if at not in self._quotes:
            self._quotes[at] = _quoted(text)
        return self._quotes[at]

    def _row(self, number: int) -> str:
        """A row as shown: the place it stands at, then its text, each quoted."""
        row = self._rows[number]
        if not row.at:
            return self._quote(number, row.text)
        # The last keys say the most of the row.
        at = row.at if len(row.at) <= _PLACE_CHARS else _CUT + row.at[-_PLACE_CHARS:]
        return f"{self._quote(f'at {at}', at)}: {self._quote(number, row.text)}"

    def _found(self, number: int) -> FoundRow:
        key = self._of[number]
        read = self._read[key]
        return FoundRow(
            key,
            self._row(number),
            self._detonation(key),
            key in self.entries.failed,
            number,
            read.last - read.first,
            read.first,
        )

    def _detonation(self, key: str) -> str:
        return detonation_read(self.entries.entries.get(key), self._later)

    def _item(self, one: str) -> dict[str, Any] | None:
        """A cited sandbox item as the run's sandbox report holds it."""
        items = self.entries.items
        return items.item(one) if items is not None else None

    def _show_item(self, one: str, why: Why) -> ShownEntry:
        text = _dumped(self._item(one))
        name = split_qualifier(one)[0]
        left = f"the first {WHOLE_CHARS} of its {len(text)} characters are shown"
        return ShownEntry(
            one,
            why,
            _quoted(text[:WHOLE_CHARS]),
            len(text) <= WHOLE_CHARS,
            left if len(text) > WHOLE_CHARS else "",
            f"detonation {name}" if name else "",
            remark=left if len(text) > WHOLE_CHARS else "",
        )

    def _show(self, key: str, why: Why, near: Sequence[int], nearest_to: str) -> ShownEntry:
        read = self._read[key]
        detonation = self._detonation(key)
        failed = "its call failed" if key in self.entries.failed else ""
        if len(read.text) <= WHOLE_CHARS:
            text = self._quote(key, read.text)
            return ShownEntry(
                key, why, text, True, failed, detonation, remark=failed, order=read.first
            )
        room = (CLAIM_ROWS_CHARS if why == "a claim" else ROWS_CHARS) - len(read.head)
        kept: list[int] = []
        for row in near:
            room -= len(self._rows[row].text)
            if room < 0:
                break
            kept.append(row)
        head = f"head: {_quoted(read.head)}" if read.head else ""
        rows = tuple((row, self._row(row)) for row in sorted(kept))
        in_all = read.last - read.first
        remark = f"{key} holds {len(read.text)} characters in all"
        if not read.to_its_end:
            remark += f", of which the rows of the first {_READ_CHARS} were read"
        if failed:
            remark += f"; {failed}"
        return ShownEntry(
            key,
            why,
            "\n".join([*([head] if head else []), *(said for _row, said in rows)]),
            False,
            f"{len(kept)} of {in_all} rows shown, those nearest to {nearest_to}; {remark}",
            detonation,
            head,
            rows,
            in_all,
            remark,
            read.first,
        )
