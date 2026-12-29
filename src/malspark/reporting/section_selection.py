"""What a section's request holds where its whole material passes the room there is for it.

The claims of the section, its tool answers, the code of its functions, the facts read before
the analysis and the openings of the run's other claims are shown whole wherever they fit
(``composer.ReportComposer._author``). Where they do not, this module chooses, by what stands
in the material and nothing else: the values a text states (numbers, addresses, names, paths,
options), the entries it cites and the texts it quotes. No tool, format or word is named here.

1. **Claims** take about :data:`CLAIMS_SHARE` of the room. Each time the claim is taken that
   adds most values nothing shown states yet for its length; a value several analysts state
   counts more. Of the others the opening, the ids and the sentences with a new value are
   shown, and what still does not fit is named by its label.
2. **Tool answers, function code, the facts read before the analysis and a very long fact of
   the section** share one pool of rows. An answer the claims name goes in whole, up to
   :data:`NAMED_SHARE` of what is left; then, each time, the row that adds most for its
   length, a value a claim states counting more.
3. **The openings of the run's other claims** take what is left, one line each.

Everything left out is named where it stood: an entry with how many of its rows are shown, a
claim by its label. The cost is linear in the material, and the rows held at once are bounded
by the room (:data:`POOL_ROOMS`).
"""

from __future__ import annotations

import heapq
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from malspark.agents.tool_fence import quoted_value
from malspark.reporting.claims_head import opening
from malspark.schemas.evidence import ENTRY_ID_RE

# The share of the room the section's claims take where they and the rest do not all fit, and
# the part of it the claims shown whole take; the rest is for the others' openings.
CLAIMS_SHARE = 0.40
WHOLE_CLAIMS_SHARE = 0.80
# The share of what the claims leave that answers the claims name take whole.
NAMED_SHARE = 0.30
# The share kept for the openings of the run's other claims.
ELSEWHERE_SHARE = 0.03
# The share of the pool the lines naming the answers may take, and the short lines of the pack.
HEADS_SHARE = 0.35
STANDING_SHARE = 0.35
# The characters of a row, about: short lines are joined up to it, a line of twice as many cut.
ROW_CHARS = 160
# A line of the pack up to this long stands whole; a fact of the section above this is rows.
STANDING_LINE_CHARS = 500
LONG_FACT_CHARS = 12_000
# The platform's lines under an answer up to this long stand under its rows too.
SHORT_TAIL_CHARS = 600
# The characters of a claim's opening, in the section's own claims and in the run's others.
OPENING_CHARS = 110
ELSEWHERE_CHARS = 100
# How many rooms of rows are weighed against each other: past it, the rows that state least are
# left out before the choice, so a huge answer costs its reading and no memory.
POOL_ROOMS = 8
# What the labels of the claims there is no room for may take together.
LABELS_CHARS = 900
# What a value counts where no claim states it is one; more where a claim does, more again where
# that claim is shown whole, and most for a text a claim quotes.
CLAIMED_WEIGHT = 3.0
WHOLE_WEIGHT = 5.0
QUOTED_WEIGHT = 40.0
# What a value already shown still counts, and what the first row of an answer counts more.
SHOWN_AGAIN = 0.05
FIRST_ROW = 1.5
# And the row a long quoted run begins in: a listing that quotes such a run at a place refers to
# what stands there, and the texts behind it are the program's next ones.
RUN_BEGINS = 40.0

# The mark of text left out between two rows.
LEFT_OUT = "[…]"

_TOKEN_RE = re.compile(r"[A-Za-z0-9_$%&@.:/\\+*#=~-]{3,}")
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z']{2,}")
_THOUSANDS_RE = re.compile(r"(?<=\d),(?=\d{3}\b)")
_HEX_RE = re.compile(r"0x[0-9a-f]+")
# A decompiler's own name of a place: a short prefix and the address.
_PLACE_NAME_RE = re.compile(r"[a-z]{2,5}[_.]0*([0-9a-f]{4,})")
_NAME_RE = re.compile(r"[0-9_\\]|[a-z][A-Z]|[A-Za-z0-9]\.[A-Za-z0-9]{2,}\Z")
_QUOTED_RE = re.compile(r"`([^`\n]{4,160})`|\"((?:[^\"\\\n]|\\.){4,160})\"")
_SHORT_QUOTED_RE = re.compile(r'"([^"\n\\]{3,60})\\*"|`([^`\n]{3,60})`')
_ADDRESS_RE = re.compile(r"0x[0-9a-fA-F]{4,16}\b")
_SENTENCE_RE = re.compile(r"(?<=[.;]) (?=[A-Z`\"'(\\])")
_BREAKS_RE = re.compile(r"(?<=[;,])(?= |[\"{\[])")
# An escape of a line break or a tab, and a written-out character: no letters of a text.
_ESCAPES_RE = re.compile(r"(?<!\\)\\+[nrt](?![a-z]{3})|\\x5[cf]")
_RUN_BEGINS_RE = re.compile(r"(?:\A|[\s(,=\[{:])\\*(?:\"[^\"]{40,}|'[^']{40,})\Z")
# The front of an escape a cut would part from its rest.
_SPLIT_ESCAPE_RE = re.compile(r"(?:\A|[^\\])(?:\\\\)*(\\(?:x[0-9a-fA-F]?|u[0-9a-fA-F]{0,3})?)\Z")
_LETTER_RE = re.compile(r"[a-z0-9]")
_LOWER = {ord(c): c.lower() for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}
# A row of the pack's function index opens with the function's address.
_FUNCTION_ROW_RE = re.compile(r"- 0x[0-9a-f]+")
# The longest token read as a value, and the letters two quoted texts are first compared by.
_VALUE_CHARS = 160
_GRAM = 8
_ALIKE = 8


@dataclass(frozen=True)
class Claim:
    """One claim of the section: its label, its line as it is shown whole, its words, its ids."""

    label: str
    line: str
    words: str
    cites: str = ""

    @property
    def agent(self) -> str:
        return self.label.rpartition(" claim ")[0]


@dataclass(frozen=True)
class Answer:
    """One tool answer or function: the line naming it, its text, the platform's lines under it."""

    head: str
    body: str
    tail: str = ""


@dataclass(frozen=True)
class Elsewhere:
    """One claim of the run no matter its section: its label, and its line with a short opening."""

    label: str
    line: str


@dataclass(frozen=True)
class Material:
    """What a section would be shown whole. ``standing`` is the text every request holds, and
    ``asked`` a question about the material: what it names counts as what a claim states."""

    claims: Sequence[Claim] = ()
    answers: Sequence[Answer] = ()
    pack: str = ""
    facts: Sequence[str] = ()
    elsewhere: Sequence[Elsewhere] = ()
    standing: str = ""
    asked: str = ""

    @property
    def long_facts(self) -> list[int]:
        """The places of the facts long enough to be shown by their rows."""
        return [at for at, fact in enumerate(self.facts) if len(fact) > LONG_FACT_CHARS]


@dataclass
class Selection:
    """What is shown of a :class:`Material`.

    ``claims`` are lines; ``answers`` hold, for each answer, ``None`` where it is shown whole,
    else its rows (``""`` for none) and the note its heading ends with; ``facts`` the facts cut
    to rows, by their place; ``elsewhere`` the lines of the run's other claims.
    """

    claims: list[str] = field(default_factory=list)
    openings: list[str] = field(default_factory=list)
    unnamed: str = ""
    answers: list[tuple[str, str] | None] = field(default_factory=list)
    unheaded: str = ""
    pack: str = ""
    facts: dict[int, str] = field(default_factory=dict)
    elsewhere: list[str] = field(default_factory=list)
    whole_claims: set[str] = field(default_factory=set)


def _value(token: str) -> str:
    """``token`` as a value of the sample's or the run's, or ``""`` for a plain word."""
    token = token.rstrip(".:,=") if token.startswith("-") else token.strip(".:,/=-~*%&")
    lower = token.lower()
    if len(token) < 3 or lower.startswith("ev_"):
        return ""
    if _HEX_RE.fullmatch(lower):
        return "0x" + (lower[2:].lstrip("0") or "0")
    if place := _PLACE_NAME_RE.fullmatch(lower):
        return "0x" + place.group(1)
    if lower.startswith("-") or _NAME_RE.search(token) or (len(token) >= 4 and token.isupper()):
        return lower.replace("\\\\", "\\")
    return ""


def values(text: str) -> set[str]:
    """The values ``text`` states: numbers, addresses, names, paths and options, each once."""
    text = _THOUSANDS_RE.sub("", text.replace("\\x5f", "_").replace("\\x5c", "\\"))
    found = {_value(token[:_VALUE_CHARS]) for token in _TOKEN_RE.findall(text)}
    found.discard("")
    return found


def _stated(text: str) -> set[str]:
    """What a claim's words state: their values and the texts they quote."""
    quoted = {f"q:{(a or b).lower()}" for a, b in _QUOTED_RE.findall(text)}
    return values(text) | quoted


def _told(text: str) -> set[str]:
    """What a row tells: its values, the entries it names and the short texts it quotes."""
    quoted = {f"q:{(a or b).lower()}" for a, b in _SHORT_QUOTED_RE.findall(text)}
    return values(text) | {m.group(0) for m in ENTRY_ID_RE.finditer(text)} | quoted


def _letters(text: str) -> tuple[str, list[int]]:
    """The letters and digits of ``text`` in lower case, and the place of each in it."""
    plain = _ESCAPES_RE.sub(lambda m: " " * len(m.group()), text.translate(_LOWER))
    places = [m.start() for m in _LETTER_RE.finditer(plain)]
    return "".join(plain[at] for at in places), places


class _Quoted:
    """The texts the claims quote, found inside a longer run of text whatever stands beside them.

    A program keeps many texts in one run with nothing between them: no word or value ends
    where one of them does. Each is looked for by its first letters, a bounded number of
    texts to one beginning, so a row is read once.
    """

    def __init__(self, claims: Iterable[Claim]) -> None:
        self.by_start: dict[str, list[str]] = {}
        texts = {_letters(a or b)[0] for c in claims for a, b in _QUOTED_RE.findall(c.words)}
        for text in sorted(texts, key=lambda t: (-len(t), t)):
            if len(text) >= _GRAM:
                alike = self.by_start.setdefault(text[:_GRAM], [])
                if len(alike) < _ALIKE:
                    alike.append(text)

    def within(self, text: str) -> list[tuple[str, int, int]]:
        """Each quoted text ``text`` holds, with where it begins and ends there."""
        if not self.by_start or len(text) < _GRAM:
            return []
        letters, places = _letters(text)
        starts = {letters[at : at + _GRAM] for at in range(len(letters) - _GRAM + 1)}
        found = []
        for start in starts & self.by_start.keys():
            for quoted in self.by_start[start]:
                at = letters.find(quoted)
                if at >= 0:
                    found.append((quoted, places[at], places[at + len(quoted) - 1] + 1))
        return found


def _cut_run(text: str, quoted: _Quoted) -> Iterator[str]:
    """A long run of text in rows of twice :data:`ROW_CHARS` at most, none ending inside a value.

    A text the claims quote begins a short row of its own; any other row ends between two
    words, else before an escape, and only a run with none of these is cut at the width.
    """
    # The first row is short: what a listing refers to is where the run begins.
    width, at = ROW_CHARS, 0
    while len(text) - at > width + ROW_CHARS:
        ahead = text[at : at + width + 2 * ROW_CHARS]
        end = width
        held = [(a, b) for _text, a, b in quoted.within(ahead) if a < end]
        if held:
            start, stop = min(held)
            end = start if start >= ROW_CHARS // 4 else max(stop, ROW_CHARS)
            end = max([end, *(b for a, b in held if a < end < b)])
        else:
            for back in range(end, end // 2, -1):
                if not (ahead[back - 1].isalnum() and ahead[back].isalnum()):
                    end = back
                    break
            if split := _SPLIT_ESCAPE_RE.search(ahead[max(0, end - 40) : end]):
                end -= len(split.group(1))
        yield text[at : at + end]
        at += end
        width = 2 * ROW_CHARS
    if at < len(text):
        yield text[at:]


def rows_of(text: str, quoted: _Quoted) -> Iterator[str]:
    """The rows of ``text``: its lines, short ones joined, a long one cut where its parts end."""
    held = ""
    for line in text.split("\n"):
        line = line.strip()
        if not line:
            continue
        if len(line) > 2 * ROW_CHARS:
            if held:
                yield held
                held = ""
            part = ""
            for piece in _BREAKS_RE.split(line):
                if len(piece) > 2 * ROW_CHARS:
                    if part:
                        yield part
                        part = ""
                    *cut, piece = _cut_run(piece, quoted)
                    yield from cut
                if part and len(part) + len(piece) > ROW_CHARS:
                    yield part
                    part = ""
                part += piece
            if part:
                yield part
            continue
        if held and len(held) + len(line) > ROW_CHARS:
            yield held
            held = ""
        held += line + "\n"
    if held:
        yield held


class _Cover:
    """Units taken one after another, each time the one that adds most for its length.

    ``weights`` say what a value adds while nothing shown states it; once shown it adds
    ``again`` of that. A value's units are gone through once, when it is first shown, so the
    whole choice is linear in what the units state.
    """

    def __init__(
        self,
        told: Sequence[Collection[str]],
        sizes: Sequence[int],
        weight: Callable[[str], float],
        *,
        lead: int,
        again: float = 0.0,
        more: Mapping[int, float] | None = None,
        shown: Collection[str] = (),
    ) -> None:
        self.told, self.sizes, self.weight = told, sizes, weight
        self.lead, self.again = lead, again
        self.shown = {value for held in told for value in held if value in shown}
        self.units: dict[str, list[int]] = defaultdict(list)
        self.worth = [(more or {}).get(at, 0.0) for at in range(len(told))]
        for at, held in enumerate(told):
            for value in sorted(held):
                worth = weight(value)
                if value in self.shown:
                    self.worth[at] += worth * again
                else:
                    self.worth[at] += worth
                    self.units[value].append(at)

    def _gain(self, at: int) -> float:
        return self.worth[at] / (self.sizes[at] + self.lead)

    def show(self, told: Iterable[str]) -> None:
        for value in told:
            if value in self.shown:
                continue
            self.shown.add(value)
            less = self.weight(value) * (1 - self.again)
            for at in self.units.pop(value, ()):
                self.worth[at] -= less

    def taken(self, room: int, *, least: int = 0) -> tuple[list[int], int]:
        """The units taken, in the order they were, and the room they leave."""
        queue = [(-self._gain(at), at) for at in range(len(self.told))]
        heapq.heapify(queue)
        out = []
        while queue and room > least:
            gain, at = heapq.heappop(queue)
            now = self._gain(at)
            if now <= 1e-12:
                continue
            if queue and now < -gain - 1e-12:
                heapq.heappush(queue, (-now, at))
                continue
            if self.sizes[at] > room:
                continue
            room -= self.sizes[at]
            out.append(at)
            self.show(self.told[at])
        return out, room


def _in_order(numbers: Sequence[int]) -> str:
    """``3, 5 to 9, 12``: numbers as a line names them, a run of them by its ends."""
    out: list[list[int]] = []
    for number in sorted(set(numbers)):
        if out and number == out[-1][1] + 1:
            out[-1][1] = number
        else:
            out.append([number, number])
    return ", ".join(
        str(a) if a == b else f"{a}, {b}" if b == a + 1 else f"{a} to {b}" for a, b in out
    )


def labels_line(claims: Sequence[Claim], room: int) -> str:
    """The claims shown by their label alone, in ``room`` characters; the rest counted."""
    if not claims:
        return ""
    by_agent: dict[str, list[int]] = defaultdict(list)
    for claim in claims:
        number = claim.label.rpartition(" ")[2]
        by_agent[claim.agent].append(int(number) if number.isdigit() else 0)
    lead = f"- {len(claims):,} more claims of this section are not shown"
    said, unnamed = "", 0
    for agent, numbers in by_agent.items():
        part = f"{'; ' if said else ': '}{agent} claim {_in_order(numbers)}"
        if agent and len(lead) + len(said) + len(part) + 60 <= room:
            said += part
        else:
            unnamed += len(numbers)
    more = f"{'; and ' if said else ', '}{unnamed:,} there is no room to name" if unnamed else ""
    return lead + said + more


def _opening_line(claim: Claim, text: str) -> str:
    label = f"[{claim.label}] " if claim.label else ""
    return f"- {label}{quoted_value(text)}{claim.cites}"


def _what_it_adds(claim: Claim, shown: set[str]) -> str:
    """A claim not shown whole: its opening, its ids and each sentence that states a new value."""
    first = opening(claim.words, OPENING_CHARS)
    got = _stated(first) | values(claim.cites)
    added = []
    for sentence in _SENTENCE_RE.split(claim.words):
        new = {value for value in _stated(sentence) if value not in shown and value not in got}
        if new:
            added.append(" ".join(sentence.split()))
            got |= new
    return _opening_line(claim, f" {LEFT_OUT} ".join([first, *added]))


def _claims(material: Material, room: int, stated: set[str], out: Selection) -> int:
    """The section's claims within ``room``, onto ``out``; the characters they take."""
    claims = material.claims
    told = [values(claim.line) | _stated(claim.words) for claim in claims]
    stating: dict[str, set[str]] = defaultdict(set)
    for claim, held in zip(claims, told, strict=True):
        for value in held:
            stating[value].add(claim.agent)

    def _weight(value: str) -> float:
        if value.startswith("w:"):
            return 0.12
        return 1 + 0.5 * (len(stating[value]) - 1) + (1 if value in stated else 0)

    cover = _Cover(
        [
            held | {f"w:{word.lower()[:7]}" for word in _WORD_RE.findall(claim.line)}
            for claim, held in zip(claims, told, strict=True)
        ],
        [len(claim.line) + 1 for claim in claims],
        _weight,
        lead=150,
    )
    whole, _left = cover.taken(int(room * WHOLE_CLAIMS_SHARE))
    kept = set(whole)
    out.claims = [claim.line for at, claim in enumerate(claims) if at in kept]
    out.whole_claims = {claims[at].label for at in kept}
    shown = {value for at in kept for value in told[at]}
    used = sum(len(line) + 1 for line in out.claims)
    others = [at for at in range(len(claims)) if at not in kept]
    labels_room = min(LABELS_CHARS, 80 + 12 * len(others))
    left = room - used - labels_room
    others.sort(key=lambda at: (-len(told[at] - shown), at))
    lines: dict[int, str] = {}
    unnamed = []
    for at in others:
        line = ""
        if left > OPENING_CHARS:
            line = _what_it_adds(claims[at], shown)
            if len(line) >= left:
                line = _opening_line(claims[at], opening(claims[at].words, OPENING_CHARS))
        if line and len(line) < left:
            left -= len(line) + 1
            lines[at] = line
            shown |= _stated(line.replace('\\"', '"'))
        else:
            unnamed.append(claims[at])
    out.openings = [lines[at] for at in sorted(lines)]
    out.unnamed = labels_line(unnamed, max(labels_room, 80))
    used += sum(len(line) + 1 for line in out.openings) + len(out.unnamed) + 1
    return used


@dataclass(frozen=True)
class _Row:
    kind: str
    unit: int
    place: int
    text: str

    @property
    def more(self) -> float:
        """What it counts beside its values: the first row of a unit, and where a run begins."""
        begins = RUN_BEGINS if _RUN_BEGINS_RE.search(self.text) else 0.0
        return begins if self.place else FIRST_ROW + begins


class _Pool:
    """The rows of the units not shown whole, the best of them held (:data:`POOL_ROOMS`)."""

    def __init__(self, room: int, quoted: _Quoted, weight: Callable[[str], float]) -> None:
        self.room, self.quoted, self.weight = max(0, room) * POOL_ROOMS, quoted, weight
        self.count: Counter[tuple[str, int]] = Counter()
        self.held: list[tuple[float, int, _Row, frozenset[str]]] = []
        self.chars = 0
        self.seen = 0

    def add(self, kind: str, unit: int, text: str) -> None:
        for place, row in enumerate(rows_of(text, self.quoted)):
            self.count[kind, unit] += 1
            told = _told(row)
            told.update(f"p:{quoted}" for quoted, _a, _b in self.quoted.within(row))
            unit_row = _Row(kind, unit, place, row)
            worth = sum(self.weight(value) for value in told) + unit_row.more
            self.seen += 1
            heapq.heappush(
                self.held,
                (
                    worth / (len(row) + 40),
                    -self.seen,
                    unit_row,
                    frozenset(told),
                ),
            )
            self.chars += len(row)
            while self.chars > self.room and self.held:
                self.chars -= len(heapq.heappop(self.held)[2].text)

    def size(self, row: _Row) -> int:
        """What a row takes where it is shown: a break, and the mark of what may be left out."""
        return len(row.text) + (1 if self.count[row.kind, row.unit] == 1 else 6)

    def taken(self, room: int, shown: set[str]) -> dict[tuple[str, int], dict[int, str]]:
        held = sorted(self.held, key=lambda row: -row[1])
        rows = [row for _worth, _seen, row, _told_ in held]
        cover = _Cover(
            [told for _worth, _seen, _row, told in held],
            [self.size(row) for row in rows],
            self.weight,
            lead=36,
            again=SHOWN_AGAIN,
            more={at: row.more for at, row in enumerate(rows)},
            shown=shown,
        )
        out: dict[tuple[str, int], dict[int, str]] = defaultdict(dict)
        for at in cover.taken(room, least=200)[0]:
            row = rows[at]
            out[row.kind, row.unit][row.place] = row.text
        shown |= cover.shown
        return out


def _joined(rows: Mapping[int, str], of: int, *, on_one_line: bool = False) -> str:
    """The rows shown, in their order, the mark where text is left out between two of them."""
    said, last = [], -1
    for place in sorted(rows):
        if place != last + 1:
            said.append(LEFT_OUT + (" " if on_one_line else "\n"))
        row = rows[place]
        said.append(
            row.replace("\n", " ") if on_one_line else row if row.endswith("\n") else row + "\n"
        )
        last = place
    if last != of - 1:
        said.append(LEFT_OUT)
    return "".join(said).rstrip()


def _pack_lines_left(lines: Sequence[str], left: Sequence[int]) -> str:
    """What names the lines of the pack not shown: how many, and the entries they stand in."""
    ids: dict[str, None] = {}
    entry, wanted = "", set(left)
    for at, line in enumerate(lines):
        if found := ENTRY_ID_RE.search(line[:24]):
            entry = found.group(0)
        if at in wanted and entry:
            ids.setdefault(entry)
    named = list(ids)[:20]
    more = f" and {len(ids) - len(named):,} more" if len(ids) > len(named) else ""
    where = f", of {', '.join(named)}{more}" if named else ""
    return f"- {len(left):,} more lines of these facts are not shown{where}"


def _long_tail(answer: Answer) -> int:
    """What the lines under an answer take that its heading was not charged for already."""
    return len(answer.tail) if len(answer.tail) > SHORT_TAIL_CHARS else 0


def select(material: Material, room: int, *, frame: int = 0) -> Selection:
    """What ``room`` characters show of ``material``; ``frame`` is what a view adds to an answer.

    The room is that of the claims, the answers with their headings, the pack, the long facts
    and the openings of the other claims. What it shows takes no more, except where the lines
    that name the answers and the claims alone pass a room of almost nothing.
    """
    out = Selection()
    room = max(0, int(room))
    claims, answers = material.claims, material.answers
    pack = [line for line in material.pack.split("\n") if line.strip()]
    long_facts = set(material.long_facts)
    stated = values(material.standing)
    for at, fact in enumerate(material.facts):
        if at not in long_facts:
            stated |= values(fact)
    elsewhere = sum(len(row.line) + 1 for row in material.elsewhere)
    kept_elsewhere = min(elsewhere, int(room * ELSEWHERE_SHARE))
    rest = (
        len(material.pack)
        + sum(len(material.facts[at]) + 1 for at in long_facts)
        + sum(len(a.head) + len(a.body) + len(a.tail) + frame + 3 for a in answers)
    )
    need = sum(len(claim.line) + 1 for claim in claims)
    claims_room = max(int(room * CLAIMS_SHARE), room - rest - kept_elsewhere)
    if need <= claims_room:
        out.claims = [claim.line for claim in claims]
        out.whole_claims = {claim.label for claim in claims}
        left = room - need
    else:
        left = room - _claims(material, claims_room, stated, out)
    # A little more than the share: a line each, and what the pool leaves goes to them too.
    kept_elsewhere = min(elsewhere, int(max(0, left) * ELSEWHERE_SHARE * 1.6))
    if rest <= left - kept_elsewhere:
        out.answers = [None] * len(answers)
        out.pack = material.pack
        left -= rest
    else:
        left = kept_elsewhere + _pooled(
            material, pack, long_facts, left - kept_elsewhere, frame, stated, out
        )
    _others(material, left, out)
    return out


def _pooled(
    material: Material,
    pack: Sequence[str],
    long_facts: Collection[int],
    left: int,
    frame: int,
    stated: set[str],
    out: Selection,
) -> int:
    """The answers, the pack and the long facts within ``left``, onto ``out``; the room left."""
    claims, answers = material.claims, material.answers
    in_whole = {
        value for claim in claims if claim.label in out.whole_claims for value in values(claim.line)
    }
    claimed = set(stated)
    cited: Counter[str] = Counter()
    asked = [Claim("", material.asked, material.asked)] if material.asked else []
    for claim in (*claims, *asked):
        told = _told(claim.line)
        claimed |= told
        cited.update({value for value in told if value.startswith(("ev_", "0x"))})
    shown = set(stated)
    for line in (*out.claims, *out.openings):
        shown |= _told(line)
    quoted = _Quoted([*claims, *asked])

    def _weight(value: str) -> float:
        if value.startswith("p:"):
            return QUOTED_WEIGHT
        return WHOLE_WEIGHT if value in in_whole else CLAIMED_WEIGHT if value in claimed else 1

    # The lines of the pack that always stand: its short ones, but for the function index's.
    standing: dict[int, str] = {}
    budget = left * STANDING_SHARE
    for at, line in enumerate(pack):
        if len(line) <= STANDING_LINE_CHARS and not _FUNCTION_ROW_RE.match(line):
            if len(line) + 1 > budget:
                continue
            standing[at] = line
            budget -= len(line) + 1
            left -= len(line) + 1
            shown |= _told(line)
    if len(standing) < len(pack):
        left -= 160
    # Every answer is named, as far as naming them leaves room for what they hold.
    budget, named_here = left * HEADS_SHARE, 0
    for answer in answers:
        cost = len(answer.head) + 40
        if len(answer.tail) <= SHORT_TAIL_CHARS:
            cost += len(answer.tail) + 40
        if cost > budget:
            break
        budget -= cost
        left -= cost
        named_here += 1
    if named_here < len(answers):
        left -= 120
        out.unheaded = (
            f"- {len(answers) - named_here:,} more tool answers and functions of this section "
            "are not shown and not named here, for want of room"
        )
    named = []
    for answer in answers[:named_here]:
        places = {"0x" + a[2:].lower().lstrip("0") for a in _ADDRESS_RE.findall(answer.head)}
        ids = {m.group(0) for m in ENTRY_ID_RE.finditer(answer.head)}
        named.append(sum(cited[name] for name in (places or ids)))
    whole: set[int] = set()
    budget = left * NAMED_SHARE
    order = sorted(
        range(named_here), key=lambda at: (-min(named[at], 4) / (400 + len(answers[at].body)), at)
    )
    for at in order:
        cost = len(answers[at].body) + _long_tail(answers[at]) + frame + 2
        if named[at] and cost <= budget:
            whole.add(at)
            budget -= cost
            left -= cost
            shown |= _told(answers[at].body)
    pool = _Pool(left, quoted, _weight)
    for at, line in enumerate(pack):
        if at not in standing:
            pool.add("pack", at, line)
    for at in range(named_here):
        if at not in whole:
            pool.add("answer", at, answers[at].body)
    for at in sorted(long_facts):
        pool.add("fact", at, material.facts[at])
        left -= 120
    taken = pool.taken(left, shown)
    used = sum(
        pool.size(_Row(kind, unit, place, row))
        for (kind, unit), rows in taken.items()
        for place, row in rows.items()
    )
    for at in range(named_here):
        rows, of = taken.get(("answer", at), {}), pool.count["answer", at]
        # Its rows are its text without the indentation: whole where that finds room too.
        blanks = len(answers[at].body) + _long_tail(answers[at]) - sum(map(len, rows.values()))
        if at in whole or not of or (len(rows) == of and blanks + frame + used <= left):
            out.answers.append(None)
            used += 0 if at in whole else max(0, blanks) + frame
        elif len(rows) == of:
            out.answers.append((_joined(rows, of), ""))
            used += frame
        elif rows:
            out.answers.append((_joined(rows, of), f"({len(rows):,} of {of:,} rows)"))
            used += frame
        else:
            out.answers.append(("", f"(not shown, {len(answers[at].body):,} characters)"))
    lines, left_out = [], []
    for at, line in enumerate(pack):
        rows = taken.get(("pack", at), {})
        if at in standing or len(rows) == pool.count["pack", at]:
            lines.append(line)
        elif rows:
            lines.append(_joined(rows, pool.count["pack", at], on_one_line=True))
        else:
            left_out.append(at)
    if left_out:
        lines.append(_pack_lines_left(pack, left_out))
    out.pack = "\n".join(lines)
    for at in sorted(long_facts):
        rows, of = taken.get(("fact", at), {}), pool.count["fact", at]
        name = material.facts[at][:80].partition(":")[0]
        if len(rows) == of:
            continue
        said = _joined(rows, of, on_one_line=True) if rows else ""
        if 0 not in rows:
            said = f"{name}: {said}"
        out.facts[at] = f"{said} ({len(rows):,} of {of:,} rows)"
    return max(0, left - used)


def _others(material: Material, left: int, out: Selection) -> None:
    """The openings of the run's other claims ``left`` characters hold, onto ``out``."""
    own = {claim.label for claim in material.claims}
    others = [row for row in material.elsewhere if row.label not in own]
    if not others:
        return
    left -= 80
    shown = set()
    for line in (*out.claims, *out.openings, out.pack):
        shown |= values(line)
    for answer, given in zip(material.answers, out.answers, strict=False):
        shown |= values(answer.body if given is None else given[0])
    adds = [len(values(row.line) - shown) / (80 + len(row.line)) for row in others]
    kept = set()
    for at in sorted(range(len(others)), key=lambda at: (-adds[at], at)):
        if len(others[at].line) + 1 <= left:
            left -= len(others[at].line) + 1
            kept.add(at)
    out.elsewhere = [others[at].line for at in sorted(kept)]
    if len(kept) < len(others):
        out.elsewhere.append(
            f"- {len(others) - len(kept):,} more claims of the run are not listed here"
        )
