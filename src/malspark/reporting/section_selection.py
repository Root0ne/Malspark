"""What a section's request holds where its whole material passes the room there is for it.

The claims of the section, its tool answers, the code of its functions, the facts read before
the analysis and the openings of the run's other claims are shown whole wherever they fit
(``composer.ReportComposer._author``). Where they do not, this module chooses, by what stands
in the material and nothing else: the values a text states (numbers, addresses, names, paths,
options), the entries it cites and the texts it quotes. No tool, format or word is named here.

1. **Claims** take about :data:`CLAIMS_SHARE` of the room. Each time the claim is taken that
   adds most values nothing shown states yet for its length; a value several analysts state
   counts more. Of the others the opening, the ids, the notes that stand on the claim and the
   sentences with a new value are shown, first of those that deny what another claim states
   or state something else beside it, and what still does not fit is named by its label.
   Wherever a claim is shown stating a value that another claim, or a part of it left out,
   denies something of, that denial is shown too or the shown claim says who holds it
   (:class:`Denials`); a claim there is no room to say so of is left by its label.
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
from functools import cached_property, partial

from malspark.agents.tool_fence import quoted_value
from malspark.pipeline.claim_drops import _refanged
from malspark.reporting.absence_answers import carries_negation, clauses_of
from malspark.reporting.claims_head import opening
from malspark.schemas.evidence import ENTRY_ID_RE

# The share of the room the section's claims take where they and the rest do not all fit, and
# the part of it the claims shown whole take; the rest is for the others' openings.
CLAIMS_SHARE = 0.40
WHOLE_CLAIMS_SHARE = 0.80
# What they leave the openings at least, beside the labels: one opening and a sentence.
LEAST_OPENINGS_CHARS = 400
# What the notes that stand on those claims take beside that share, as a share of it, so that a
# note takes the room of a tool answer's row and never that of another claim's words.
NOTES_SHARE = 0.10
# The share of the room of the claims not shown whole that what they deny takes before any is
# shown for what it adds: first what is denied of a claim shown whole, then the denials of the
# values the fewest claims state, which name what is denied and not only where it stands.
DENIALS_SHARE = 0.10
# The characters of a denial shown behind the claim it speaks against, and how many stand there.
DENIAL_CHARS = 200
DENIALS_BEHIND = 2
# The most claims counted that deny something of what one claim states.
DENIERS_COUNTED = 100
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
# A quote that begins or ends a value: one no backslash escapes.
_QUOTE_RE = re.compile(r'(?<!\\)(?:\\\\)*+"')
# The front of an escape a cut would part from its rest.
_SPLIT_ESCAPE_RE = re.compile(r"(?:\A|[^\\])(?:\\\\)*(\\(?:x[0-9a-fA-F]?|u[0-9a-fA-F]{0,3})?)\Z")
_LETTER_RE = re.compile(r"[a-z0-9]")
_LOWER = {ord(c): c.lower() for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}
# Where a sentence ends for what it denies: a denial never reaches into the next one.
_ENDS_RE = re.compile(r"(?<=[.!?;])\s+|\n+")
# What one value has in common with another spelling of it: a URL's host, a host or an address
# before its port, and the last part of a path where that has an extension.
_HOST_RE = re.compile(r"[a-z][a-z0-9+.-]*://([^/\\:]+)|([a-z0-9-]+(?:\.[a-z0-9-]+)+):\d{1,5}\Z")
_FILE_RE = re.compile(r"[\\/]([^\\/]+\.[a-z0-9]{1,8})\Z")
# A value or a quoted text held out of a sentence while its clauses are read.
_HOLDS_RE = re.compile(
    r"(?<!\w)(?:`[^`\n]{0,400}+`|\"(?:[^\"\\\n]|\\.){0,400}+\")"
    rf"|(?P<token>{_TOKEN_RE.pattern})"
)
_HELD_RE = re.compile("\x00(\\d+)\x00")
# A row of the pack's function index opens with the function's address.
_FUNCTION_ROW_RE = re.compile(r"- 0x[0-9a-f]+")
# The longest token read as a value, and the letters two quoted texts are first compared by.
_VALUE_CHARS = 160
_GRAM = 8
_ALIKE = 8


@dataclass(frozen=True)
class Claim:
    """One claim of the section: its label, its line as it is shown whole, its words, its ids.

    What stands on the claim goes with every shorter form of it: ``mark`` the debate's notes in
    a few words, ``kinds`` what they are, for a claim named by its label, ``noted`` what the
    platform adds to a text of the claim, and ``older`` the claim's row of
    ``detonation_scope.list_mark``. ``read`` are the analyst's own words, without what the
    platform writes among them, read for what the claim states and denies; ``words`` where empty.
    """

    label: str
    line: str
    words: str
    cites: str = ""
    mark: str = ""
    kinds: tuple[str, ...] = ()
    noted: Callable[[str], str] | None = field(default=None, compare=False)
    older: tuple[str, int, tuple[str, ...]] = ("", 0, ())
    read: str = ""

    @property
    def agent(self) -> str:
        return self.label.rpartition(" claim ")[0]

    def notes(self, text: str) -> str:
        """What the platform adds to ``text``, a part of the claim's words. The parts the mark
        stands between are read apart: no statement goes across it."""
        return self.noted(text.replace(f" {LEFT_OUT}", "\n")) if self.noted is not None else ""


@dataclass(frozen=True)
class Answer:
    """One tool answer or function: the line naming it, its text, the platform's lines under it."""

    head: str
    body: str
    tail: str = ""


@dataclass(frozen=True)
class Elsewhere:
    """One claim of the run no matter its section: its label, its line with a short opening, and
    the claim itself, for a sentence past the opening that denies what the section's own state."""

    label: str
    line: str
    claim: Claim | None = None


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

    @cached_property
    def others(self) -> list[Elsewhere]:
        """The run's claims that are none of the section's own."""
        own = {claim.label for claim in self.claims}
        return [row for row in self.elsewhere if row.label not in own]

    @cached_property
    def denials(self) -> Denials:
        """What the claims deny: the section's own by their places, then the others with words."""
        return Denials([*self.claims, *(row.claim for row in self.others if row.claim)])

    def left_out_by(self, shown: Selection) -> bool:
        """Whether ``shown`` leaves out or cuts anything of the section's own material."""

        def _lines(pack: str) -> list[str]:
            return [line for line in pack.split("\n") if line.strip()]

        return bool(
            shown.openings
            or shown.unnamed
            or shown.hidden
            or shown.facts
            # An answer shown by all its rows has its text without the indentation.
            or any(given is not None and (given[1] or not given[0]) for given in shown.answers)
            or _lines(shown.pack) != _lines(self.pack)
        )


@dataclass
class Selection:
    """What is shown of a :class:`Material`.

    ``claims`` are lines; ``answers`` hold, for each answer, ``None`` where it is shown whole,
    else its rows (``""`` for none) and the note its heading ends with, ``hidden`` the places of
    those not named either, which ``unheaded`` counts; ``facts`` the facts cut to rows, by their
    place; ``elsewhere`` the lines of the run's other claims, and ``unlisted`` the count of the
    rest. ``denied`` are the values a claim shown denies something of.
    """

    claims: list[str] = field(default_factory=list)
    openings: list[str] = field(default_factory=list)
    unnamed: str = ""
    answers: list[tuple[str, str] | None] = field(default_factory=list)
    hidden: set[int] = field(default_factory=set)
    unheaded: str = ""
    pack: str = ""
    facts: dict[int, str] = field(default_factory=dict)
    elsewhere: list[str] = field(default_factory=list)
    unlisted: str = ""
    whole_claims: set[str] = field(default_factory=set)
    denied: set[str] = field(default_factory=set)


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
    """The claims shown by their label alone, in ``room`` characters, and what stands on them;
    the rest counted."""
    if not claims:
        return ""
    are = "claim of this section is" if len(claims) == 1 else "claims of this section are"
    line = f"- {len(claims):,} more {are} not shown"
    said, unnamed = _labels(claims, room - len(line) - 60)
    line += f": {said}" if said else ""
    if unnamed:
        line += f"{'; and ' if said else ', '}{unnamed:,} there is no room to name"
    of_kind: dict[str, list[Claim]] = defaultdict(list)
    for claim in claims:
        for kind in claim.kinds:
            of_kind[kind].append(claim)
    for kind, held in of_kind.items():
        said, unnamed = _labels(held, room - len(line) - len(kind) - 30)
        of_them = " more" if said else " of them" if len(claims) > 1 else ""
        more = f"{' and ' if said else ''}{unnamed:,}{of_them}"
        part = f". {kind[:1].upper()}{kind[1:]}: {said}{more if unnamed else ''}"
        # A kind there is no room to say is still counted: a claim never loses what stands on it.
        line += part
    return line


def _labels(claims: Sequence[Claim], room: int) -> tuple[str, int]:
    """The labels of ``claims`` by analyst, as far as ``room`` goes, and how many it leaves."""
    by_agent: dict[str, list[int]] = defaultdict(list)
    for claim in claims:
        number = claim.label.rpartition(" ")[2]
        by_agent[claim.agent].append(int(number) if number.isdigit() else 0)
    said, unnamed = "", 0
    for agent, numbers in by_agent.items():
        part = f"{'; ' if said else ''}{agent} claim {_in_order(numbers)}"
        if agent and len(said) + len(part) <= room:
            said += part
        else:
            unnamed += len(numbers)
    return said, unnamed


def _labels_room(claims: Sequence[Claim], room: int) -> tuple[int, int]:
    """What :func:`labels_line` may take for the labels of ``claims`` where ``room`` is all there
    is, and what it may take more for the notes that stand on them."""
    most = min(LABELS_CHARS, max(80, room // 2))
    labels = min(most, 80 + 12 * len(claims))
    kinds = Counter(kind for claim in claims for kind in claim.kinds)
    notes = sum(len(kind) + 20 + 12 * count for kind, count in kinds.items())
    return labels, min(most - labels, notes)


def _opening_line(claim: Claim, text: str) -> str:
    label = f"[{claim.label}] " if claim.label else ""
    mark = f" ({claim.mark})" if claim.mark else ""
    return f"- {label}{quoted_value(text)}{claim.cites}{mark}"


def _met(value: str) -> str:
    """What ``value`` is met by in another claim, which may write it in another spelling."""
    if host := _HOST_RE.match(value):
        return host.group(1) or host.group(2)
    file = _FILE_RE.search(value)
    return file.group(1) if file else value


def _sides(text: str) -> tuple[set[str], set[str]]:
    """What ``text`` states something of, and what it denies something of, by clause, each value
    as another claim's is compared with it (:func:`_met`).

    No value and no quoted text is parted by a mark that ends a clause, and none makes a denial
    by a word in it: what a source or an option says is no word of the claim's.
    """
    says, denies = _by_clause(_refanged(text))
    return {_met(value) for value in says}, {_met(value) for value in denies}


def _by_clause(text: str) -> tuple[set[str], set[str]]:
    """:func:`_sides`, each value as it is written."""
    sides: tuple[set[str], set[str]] = (set(), set())
    if not carries_negation(text):
        return _stated(text), set()
    held: list[set[str]] = []

    def _hold(found: re.Match[str]) -> str:
        token = found["token"]
        if token is None:
            stated, rest = _stated(found.group()), ""
        elif token.isalpha() or not (value := _value(token[:_VALUE_CHARS])):
            return token
        else:
            stated, rest = {value}, token[len(token.rstrip(".:,;")) :]
        held.append(stated)
        return f" \x00{len(held) - 1}\x00 {rest}"

    text = _THOUSANDS_RE.sub("", text.replace("\x00", " "))
    text = text.replace("\\x5f", "_").replace("\\x5c", "\\")
    for sentence in _ENDS_RE.split(_HOLDS_RE.sub(_hold, text)):
        for clause in clauses_of(sentence):
            side = sides[carries_negation(clause)]
            side.update(values(_HELD_RE.sub(" ", clause)))
            for place in _HELD_RE.findall(clause):
                side |= held[int(place)]
    return sides


# What a mark says of the claim it names: true of any clause a denial was read in.
_NAMED_THERE = "a clause with a negation there names a value, host or file name of this claim"


class Denials:
    """Which claims deny something of which value: every claim read once, by its clauses.

    A claim is named by its place in ``claims``. What is asked of one shown claim is found by
    the values it states, so no claim is compared with all the others. The ``silent`` speak
    against no other claim.
    """

    def __init__(self, claims: Sequence[Claim], silent: Collection[int] = ()) -> None:
        self.claims = claims
        self.sides = [_sides(claim.read or claim.words) for claim in claims]
        self.by_value: dict[str, list[int]] = defaultdict(list)
        for at in sorted(set(range(len(claims))) - set(silent), key=self._by_label):
            for value in self.sides[at][1]:
                self.by_value[value].append(at)
        # What a mark takes at most, whichever claim it names.
        longest = max(
            (len(claims[at].label) for held in self.by_value.values() for at in held), default=0
        )
        self.most = len(self._said("x" * longest, DENIERS_COUNTED + 1, own=True))

    def _by_label(self, at: int) -> tuple[str, int, int]:
        agent, _, number = self.claims[at].label.rpartition(" claim ")
        return agent, int(number) if number.isdigit() else 0, at

    def shown(self, at: int, text: str | None) -> tuple[set[str], set[str]]:
        """The two sides of the claim at ``at`` shown as ``text`` (``None``: whole). What the
        platform writes among its words states and denies nothing for it."""
        says, denies = self.sides[at]
        if text is None:
            return says, denies
        shown = _sides(text)
        return shown[0] & (says | denies), shown[1] & denies

    def open(self, stated: Iterable[str], denied: Collection[str]) -> set[str]:
        """What is denied of ``stated`` by a claim and in nothing shown, as ``denied`` names it."""
        return {value for value in stated if value in self.by_value and value not in denied}

    def mark(self, at: int, text: str | None, denied: Collection[str]) -> str:
        """What stands behind the claim at ``at`` shown as ``text`` (``None``: whole), beside
        ``denied``: which claim denies something of a value it states there, by the first label
        and the count, and whether a part of it left out does. ``""`` where nothing does."""
        says, denies = self.shown(at, text)
        left = self.open(says, denied) - denies
        own = text is not None and not left.isdisjoint(self.sides[at][1])
        firsts: list[int] = []
        by: set[int] = set()
        for value in left:
            named = [other for other in self.by_value[value][: DENIERS_COUNTED + 2] if other != at]
            firsts += named[:1]
            if len(by) <= DENIERS_COUNTED:
                by.update(named)
        if not firsts:
            return self._said("", 0, own=True) if own else ""
        label = self.claims[min(firsts, key=self._by_label)].label
        return self._said(label or "a claim without a label", len(by) - 1, own=own)

    @staticmethod
    def _said(label: str, more: int, *, own: bool) -> str:
        parts = ["a part of this claim left out here"] if own else []
        if label:
            count = f"over {DENIERS_COUNTED - 1}" if more >= DENIERS_COUNTED else f"{more}"
            others = f" and {count} more claim{'' if more == 1 else 's'}" if more else ""
            parts.append(f"{label}{others}")
        return f" (compare {' and '.join(parts)}: {_NAMED_THERE})"

    def behind(self, at: int, denied: set[str], room: int) -> str:
        """The denials ``room`` holds behind the claim at ``at`` shown whole, each a sentence of
        the claim that denies, or a clause of a long one, with what stands on that claim and the
        mark of a value it states there itself; what they deny is added to ``denied``."""
        out = ""
        for _ in range(DENIALS_BEHIND):
            left = self.open(self.sides[at][0], denied) - self.sides[at][1]
            firsts = [(self._by_label(self.by_value[value][0]), value) for value in left]
            if not firsts:
                break
            value = min(firsts)[1]
            other = self.by_value[value][0]
            claim = self.claims[other]
            text = _denying(claim, value)
            said = f" (compare, {_NAMED_THERE}: {_opening_line(claim, text)[2:]}"
            if not text or len(said) + 1 > room:
                break
            denies = self.shown(other, text)[1]
            said += f"{claim.notes(text)}{self.mark(other, text, denied | denies)})"
            if len(said) > room:
                break
            room -= len(said)
            denied |= denies
            out += said
        return out


def _denying(claim: Claim, value: str) -> str:
    """The sentence of ``claim`` that denies something of ``value``, its clause where the
    sentence is long, the mark where text is left out; ``""`` where neither is short enough."""
    text = " ".join(claim.words.split())
    for sentence in _SENTENCE_RE.split(text):
        if value not in _sides(sentence)[1]:
            continue
        for part in (sentence, *clauses_of(sentence)):
            if len(part) <= DENIAL_CHARS and value in _sides(part)[1]:
                before, _, after = text.partition(part)
                return f"{f'{LEFT_OUT} ' if before else ''}{part}{f' {LEFT_OUT}' if after else ''}"
    return ""


class _Parts:
    """A claim not shown whole: its opening, and its sentences as they stand to the others'.

    ``against`` are the values another claim, or another sentence of this one, states something
    of and nothing shown denies: a sentence that denies something of one states no new value and
    is kept all the same.
    """

    def __init__(self, claim: Claim, against: Collection[str], width: int = OPENING_CHARS) -> None:
        self.claim = claim
        self.text = " ".join(claim.words.split())
        first = opening(self.text, width)
        self.first = len(self.text) if first == self.text else len(first) - 1
        self.sentences: list[tuple[int, int]] = []
        at = 0
        for part in _SENTENCE_RE.split(self.text):
            self.sentences.append((at, at + len(part)))
            at += len(part) + 1
        self.denials = {
            span
            for span in self.sentences
            if against and not _sides(self.text[slice(*span)])[1].isdisjoint(against)
        }

    def _text(self, spans: Iterable[tuple[int, int]]) -> str:
        """The opening and ``spans``, the mark wherever text between or after them is left out."""
        held = [[0, self.first]]
        for start, end in spans:
            if start <= held[-1][1] + 1:
                held[-1][1] = max(held[-1][1], end)
            else:
                held.append([start, end])
        text = f" {LEFT_OUT} ".join(self.text[start:end] for start, end in held)
        return text if held[-1][1] == len(self.text) else f"{text} {LEFT_OUT}"

    def what_it_adds(self, shown: Collection[str]) -> str:
        """Its opening, each sentence that states a new value and each denial."""
        got = _stated(self.text[: self.first]) | values(self.claim.cites)
        added = []
        for span in self.sentences:
            if span[1] <= self.first:
                continue
            stated = _stated(self.text[slice(*span)])
            new = {value for value in stated if value not in shown and value not in got}
            if new or span in self.denials:
                added.append(span)
                got |= new
        return self._text(added)

    def what_it_denies(self) -> str:
        """Its opening and each sentence that denies something of what another claim states."""
        return self._text(span for span in self.sentences if span in self.denials)

    def opening(self) -> str:
        return self._text(())


def _whole(material: Material, room: int, out: Selection) -> list[str]:
    """Every claim of the section whole, with what a claim that is none of them denies something
    of it: the denial itself in ``room`` for all, else which claim holds it."""
    denials = material.denials
    for _says, denies in denials.sides[: len(material.claims)]:
        out.denied |= denies
    lines = []
    for at, claim in enumerate(material.claims):
        behind = denials.behind(at, out.denied, room)
        room -= len(behind)
        lines.append(claim.line + behind + denials.mark(at, None, out.denied))
    return lines


def _claims(material: Material, room: int, stated: set[str], out: Selection) -> int:
    """The section's claims within ``room``, onto ``out``; the characters they take."""
    claims, denials = material.claims, material.denials
    told = [values(claim.line) | _stated(claim.words) for claim in claims]
    stating: dict[str, set[str]] = defaultdict(set)
    for claim, held in zip(claims, told, strict=True):
        for value in held:
            stating[value].add(claim.agent)

    def _weight(value: str) -> float:
        if value.startswith("w:"):
            return 0.12
        return 1 + 0.5 * (len(stating[value]) - 1) + (1 if value in stated else 0)

    # What each claim denies something of that another claim states something of.
    sides = denials.sides[: len(claims)]
    asserted = Counter(value for says, _denies in sides for value in says)
    # A claim another one denies something of takes the room of the mark that says so.
    marks = [denials.most if denials.open(says, denies) else 0 for says, denies in sides]
    cover = _Cover(
        [
            held | {f"w:{word.lower()[:7]}" for word in _WORD_RE.findall(claim.line)}
            for claim, held in zip(claims, told, strict=True)
        ],
        [len(claim.line) + 1 + mark for claim, mark in zip(claims, marks, strict=True)],
        _weight,
        lead=150,
    )
    spared = room - _labels_room(claims, room)[0] - LEAST_OPENINGS_CHARS
    whole, _left = cover.taken(min(int(room * WHOLE_CLAIMS_SHARE), spared))
    kept = set(whole)
    out.whole_claims = {claims[at].label for at in kept}
    shown = {value for at in kept for value in told[at]}
    denied = out.denied
    for at in kept:
        denied |= sides[at][1]
    against_whole = {value for at in kept for value in denials.open(sides[at][0], denied)}
    marked = [at for at in sorted(kept) if denials.open(sides[at][0], denied)]
    used = sum(len(claims[at].line) + 1 for at in kept)
    kept_for_marks = sum(marks[at] for at in marked)
    others = [at for at in range(len(claims)) if at not in kept]
    labels_room, kinds_room = _labels_room([claims[at] for at in others], room)
    left = room - used - labels_room - kept_for_marks

    def _against(at: int) -> set[str]:
        """What it denies something of that another claim states, or another part of it."""
        return {value for value in sides[at][1] - denied if asserted[value]}

    lines: dict[int, str] = {}
    charged: dict[int, tuple[int, int]] = {}
    spare = max(0, int(room * NOTES_SHARE) - kinds_room)

    def _give(at: int, *forms: Callable[[], str]) -> None:
        """The first of ``forms`` there is room for, in place of what is shown of the claim."""
        nonlocal left, spare, shown
        words, notes = charged.get(at, (0, 0))
        for form in forms:
            text = form()
            line = _opening_line(claims[at], text)
            if len(line) >= left + words + spare + notes:
                continue
            said = claims[at].notes(text) + denials.mark(at, text, denied)
            line += said
            noted = min(spare + notes, len(said) + len(claims[at].mark))
            if len(line) + 1 - noted <= left + words:
                left += words - (len(line) + 1 - noted)
                spare += notes - noted
                lines[at], charged[at] = line, (len(line) + 1 - noted, noted)
                shown |= _stated(line.replace('\\"', '"'))
                denied.update(denials.shown(at, text)[1])
                return

    # What contradicts the rest is what a section cannot do without: each denial of what
    # another claim states has its place before any claim is shown for what it adds.
    denying = [
        (against.isdisjoint(against_whole), min(asserted[value] for value in against), at)
        for at in others
        if (against := _against(at))
    ]
    budget = left * DENIALS_SHARE
    for _apart, _stated_by, at in sorted(denying):
        if budget > 0 and left > OPENING_CHARS and (against := _against(at)):
            before = left
            _give(at, _Parts(claims[at], against).what_it_denies)
            budget -= before - left
    # A claim shown whole that is still denied something of: the denial alone behind it, else
    # the mark it has its room for already.
    behind: dict[int, str] = {}
    for at in marked:
        if denials.open(sides[at][0], denied):
            behind[at] = denials.behind(at, denied, int(max(0, min(budget, left))))
            behind[at] += denials.mark(at, None, denied)
        spent = len(behind.get(at, "")) - marks[at]
        left, budget = left - spent, budget - max(0, spent)
    out.claims = [claims[at].line + behind.get(at, "") for at in sorted(kept)]
    used = sum(len(line) + 1 for line in out.claims)

    def _order(at: int) -> tuple[bool, int, int]:
        # Then another analyst's word on a thing already shown, then what adds most.
        new = told[at] - shown
        beside = new and any(
            value in shown and stating[value] != {claims[at].agent} for value in told[at] - new
        )
        return not beside, -len(new), at

    for at in sorted(others, key=_order):
        if left > OPENING_CHARS:
            says, denies = sides[at]
            parts = _Parts(claims[at], denies if at in lines else denies & says)
            forms: list[Callable[[], str]] = [partial(parts.what_it_adds, shown)]
            if at not in lines:
                forms += [parts.what_it_denies, parts.opening] if parts.denials else [parts.opening]
            _give(at, *forms)
    unnamed = [claims[at] for at in others if at not in lines]
    out.openings = [lines[at] for at in sorted(lines)]
    out.unnamed = labels_line(unnamed, labels_room + kinds_room)
    used += sum(len(line) + 1 for line in out.openings) + len(out.unnamed) + 1
    return used


@dataclass(frozen=True)
class _Row:
    kind: str
    unit: int
    place: int
    text: str
    # Whether the row begins, and ends, inside a quoted value of its line.
    begins_quoted: bool = False
    ends_quoted: bool = False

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
        inside = False
        for place, row in enumerate(rows_of(text, self.quoted)):
            begins = inside
            if kind != "answer":
                inside ^= len(_QUOTE_RE.findall(row)) % 2 == 1
            self.count[kind, unit] += 1
            told = _told(row)
            told.update(f"p:{quoted}" for quoted, _a, _b in self.quoted.within(row))
            unit_row = _Row(kind, unit, place, row, begins, inside)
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
        quotes = row.begins_quoted + row.ends_quoted
        return len(row.text) + (1 if self.count[row.kind, row.unit] == 1 else 6 + quotes)

    def taken(self, room: int, shown: set[str]) -> dict[tuple[str, int], dict[int, _Row]]:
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
        out: dict[tuple[str, int], dict[int, _Row]] = defaultdict(dict)
        for at in cover.taken(room, least=200)[0]:
            row = rows[at]
            out[row.kind, row.unit][row.place] = row
        shown |= cover.shown
        return out


def _joined(rows: Mapping[int, _Row], of: int, *, on_one_line: bool = False) -> str:
    """The rows shown, in their order, the mark where text is left out between two of them.

    ``on_one_line`` a value cut by the mark is closed before it and opened again after it: what
    stands between two quotes stays a quoted value.
    """
    said, last = [], -1
    for place in sorted(rows):
        row = rows[place]
        if place != last + 1:
            if on_one_line and last >= 0 and rows[last].ends_quoted:
                said.append('"')
            said.append(LEFT_OUT + (" " if on_one_line else "\n"))
            if on_one_line and row.begins_quoted:
                said.append('"')
        if on_one_line:
            said.append(row.text.replace("\n", " "))
        else:
            said.append(row.text if row.text.endswith("\n") else row.text + "\n")
        last = place
    if last != of - 1:
        if on_one_line and last >= 0 and rows[last].ends_quoted:
            said.append('"')
        said.append(LEFT_OUT)
    return "".join(said).rstrip()


def _pack_lines_left(lines: Sequence[str], left: Sequence[int], most: int) -> str:
    """What names the lines of the pack not shown: how many, and ``most`` of the entries they
    stand in."""
    ids: dict[str, None] = {}
    entry, wanted = "", set(left)
    for at, line in enumerate(lines):
        if found := ENTRY_ID_RE.search(line[:24]):
            entry = found.group(0)
        if at in wanted and entry:
            ids.setdefault(entry)
    named = list(ids)[:most]
    more = f" and {len(ids) - len(named):,} more" if len(ids) > len(named) else ""
    where = f", of {', '.join(named)}{more}" if named else ""
    are = "line of these facts is" if len(left) == 1 else "lines of these facts are"
    return f"- {len(left):,} more {are} not shown{where}"


def _long_tail(answer: Answer) -> int:
    """What the lines under an answer take that its heading was not charged for already."""
    return len(answer.tail) if len(answer.tail) > SHORT_TAIL_CHARS else 0


def select(material: Material, room: int, *, frame: int = 0, listing: bool = True) -> Selection:
    """What ``room`` characters show of ``material``; ``frame`` is what a view adds to an answer.

    Without ``listing`` the run's other claims are counted and none is listed.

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
    elsewhere = sum(len(row.line) + 1 for row in material.elsewhere) if listing else 0
    kept_elsewhere = min(elsewhere, int(room * ELSEWHERE_SHARE))
    rest = (
        len(material.pack)
        + sum(len(material.facts[at]) + 1 for at in long_facts)
        + sum(len(a.head) + len(a.body) + len(a.tail) + frame + 3 for a in answers)
    )
    claims_room = max(int(room * CLAIMS_SHARE), room - rest - kept_elsewhere)
    need = sum(len(claim.line) + 1 for claim in claims)
    if need <= claims_room:
        lines = _whole(material, int((claims_room - need) * DENIALS_SHARE), out)
        need = sum(len(line) + 1 for line in lines)
    if need <= claims_room:
        out.claims = lines
        out.whole_claims = {claim.label for claim in claims}
        left = room - need
    else:
        out.denied = set()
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
    _others(material, left if listing else 0, out)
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
    budget, headed = left * HEADS_SHARE, []
    for at, answer in enumerate(answers):
        cost = len(answer.head) + 40
        if len(answer.tail) <= SHORT_TAIL_CHARS:
            cost += len(answer.tail) + 40
        if cost > budget:
            out.hidden.add(at)
            continue
        budget -= cost
        left -= cost
        headed.append(at)
    if out.hidden:
        left -= 120
        are = (
            "tool answer or function of this section is"
            if len(out.hidden) == 1
            else "tool answers and functions of this section are"
        )
        out.unheaded = (
            f"- {len(out.hidden):,} more {are} not shown and not named here, for want of room"
        )
    named = {}
    for at in headed:
        head = answers[at].head
        places = {"0x" + a[2:].lower().lstrip("0") for a in _ADDRESS_RE.findall(head)}
        ids = {m.group(0) for m in ENTRY_ID_RE.finditer(head)}
        named[at] = sum(cited[name] for name in (places or ids))
    whole: set[int] = set()
    budget = left * NAMED_SHARE
    order = sorted(headed, key=lambda at: (-min(named[at], 4) / (400 + len(answers[at].body)), at))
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
    for at in headed:
        if at not in whole:
            pool.add("answer", at, answers[at].body)
    for at in sorted(long_facts):
        pool.add("fact", at, material.facts[at])
        left -= 120
    taken = pool.taken(left, shown)
    used = sum(pool.size(row) for rows in taken.values() for row in rows.values())
    for at in range(len(answers)):
        if at in out.hidden:
            out.answers.append(("", ""))
            continue
        rows, of = taken.get(("answer", at), {}), pool.count["answer", at]
        # Its rows are its text without the indentation: whole where that finds room too.
        blanks = (
            len(answers[at].body)
            + _long_tail(answers[at])
            - sum(len(row.text) for row in rows.values())
        )
        if at in whole or (len(rows) == of and blanks + frame + used <= left):
            out.answers.append(None)
            used += 0 if at in whole else max(0, blanks) + frame
        elif rows:
            some = f"({len(rows):,} of {of:,} rows)" if len(rows) < of else ""
            out.answers.append((_joined(rows, of), some))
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
        lines.append(_pack_lines_left(pack, left_out, 20 if left > 0 else 0))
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
    others, denials = material.others, material.denials
    if not others:
        return
    left -= 80
    own = len(material.claims)
    said = denials.open(
        {value for says, _denies in denials.sides[:own] for value in says}, out.denied
    )
    lines, texts, denies = [], [], []
    # Where each row's claim stands among the denials: behind the section's own.
    places: list[int | None] = []
    behind = own
    for row in others:
        line, text, first = row.line, "", False
        places.append(behind if row.claim is not None else None)
        if row.claim is not None:
            text = opening(row.claim.words, ELSEWHERE_CHARS)
            if first := not denials.sides[behind][1].isdisjoint(said):
                parts = _Parts(row.claim, said, ELSEWHERE_CHARS)
                if any(end > parts.first for _start, end in parts.denials):
                    text = parts.what_it_denies()
                    line = _opening_line(row.claim, text)
            behind += 1
        lines.append(line)
        texts.append(text)
        denies.append(first)
    shown = set()
    for line in (*out.claims, *out.openings, out.pack):
        shown |= values(line)
    for answer, given in zip(material.answers, out.answers, strict=False):
        shown |= values(answer.body if given is None else given[0])
    adds = [len(values(line) - shown) / (80 + len(line)) for line in lines]
    kept = set()
    # A denial of what the section's own claims state first, then what adds most.
    for at in sorted(range(len(others)), key=lambda at: (not denies[at], -adds[at], at)):
        if len(lines[at]) + 1 > left:
            continue
        place = places[at]
        line = lines[at]
        if place is not None:
            line += denials.mark(place, texts[at], out.denied)
        if len(line) + 1 <= left:
            left -= len(line) + 1
            lines[at] = line
            if place is not None:
                out.denied |= denials.shown(place, texts[at])[1]
            kept.add(at)
    out.elsewhere = [lines[at] for at in sorted(kept)]
    if missing := [row for at, row in enumerate(others) if at not in kept]:
        are = "claim of the run is" if len(missing) == 1 else "claims of the run are"
        marked = sum(bool(row.claim and row.claim.mark) for row in missing)
        of_them = "" if len(missing) == 1 else f"{marked:,} of them "
        named = f", {of_them}named by an objection" if marked else ""
        out.unlisted = f"- {len(missing):,} more {are} not listed here{named}"
