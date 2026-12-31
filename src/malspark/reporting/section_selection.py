"""What a section's request holds where its whole material passes the room there is for it.

The claims of the section, its tool answers, the code of its functions, the facts read before
the analysis and the openings of the run's other claims are shown whole wherever they fit
(``composer.ReportComposer._author``). Where they do not, this module chooses, by what stands
in the material and nothing else: the values a text states (numbers, addresses, names, paths,
options), the entries it cites and the texts it quotes. No tool, format or word is named here.

1. **Claims** are all shown whole, before any tool answer, where they fit :data:`CLAIMS_SHARE`
   of the room. Else they take about that much of it: each time the claim is taken that adds
   most values nothing shown states yet for its length; a value several analysts state counts
   more, and so does a claim that denies what another one states or that uses a word of the
   section's task few claims use. Those that count most of the rest are shown by their opening,
   their ids and the notes that stand on them, never with a part left out in between, and what
   still does not fit is named by its label. Wherever a claim is shown stating a value
   that another claim, or a part of it left out, denies something of, the shown claim says who
   holds that (:class:`Denials`) if it is not shown too.
2. **Tool answers, function code, the facts read before the analysis and a very long fact of
   the section** share one pool of rows. An answer the claims name goes in whole, up to
   :data:`NAMED_SHARE` of what is left; then, each time, the row that adds most for its
   length, a value a claim states counting more. Of the code of a function a claim names, the
   rows that compare with a constant or ask a call about a text count more, of any code those
   that call a function a claim names, and the heading says how many of these it leaves out
   (:data:`DECIDING_LEFT`).
   A running text (a usage text, a note, a script, one listing) is one row: whole, or its
   place says how long it is, what it begins with and which entry holds it, those the claims
   speak of most before the others (:data:`TEXTS_NAMED`). Those that the
   section's claims speak of go in before any other row, and one there is no room for is
   told in :attr:`Selection.own_left`. A row is parted nowhere but between two things: an
   option stays with what it does, a constant with the condition that sets it, and a row taken
   out of a list says what the list is of. Where the run has more than one detonation, each
   row of a sandbox entry says which one recorded it.
3. **The openings of the run's other claims** take what is left, one line each; one that denies
   what the section's own claims state stands whole where there is room.

Everything left out is named where it stood: an entry with how many of its rows are shown, a
claim by its label. The cost is linear in the material, and the rows held at once are bounded
by the room (:data:`POOL_ROOMS`).
"""

from __future__ import annotations

import heapq
import math
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property

from malspark.agents.tool_fence import quoted_value
from malspark.pipeline.claim_drops import _refanged
from malspark.reporting.absence_answers import carries_negation, clauses_of
from malspark.reporting.claims_head import opening
from malspark.schemas.evidence import ENTRY_ID_RE

# The share of the room the section's claims take before any tool answer: all of them whole where
# they fit it, else this part of it for the claims shown whole and the rest for the others'
# openings, which state little for their length.
CLAIMS_SHARE = 0.40
WHOLE_CLAIMS_SHARE = 0.90
# What they leave the openings at least, beside the labels: one opening and a sentence.
LEAST_OPENINGS_CHARS = 400
# What the notes that stand on those claims take beside that share, as a share of it, so that a
# note takes the room of a tool answer's row and never that of another claim's words.
NOTES_SHARE = 0.10
# What a claim counts more that denies something of what another claim states: what contradicts
# the rest is what a section cannot do without.
DENIES = 4.0
# What a word of the section's task counts in a claim that uses it, by how few claims do, and how
# few they must be: fewer than the number of the claims to this power. The others are plain words.
TASK_WORD = 2.0
FEW_CLAIMS = 0.4
# The most claims counted that deny something of what one claim states.
DENIERS_COUNTED = 100
# The share of what the claims leave that answers the claims name take whole. A small one: the
# rows of a long answer that state what the claims state, beside those of the others, hold more
# of a section's subject than one answer whole.
NAMED_SHARE = 0.10
# The share kept for the openings of the run's other claims.
ELSEWHERE_SHARE = 0.03
# The share of the pool the lines naming the answers may take, and the short lines of the pack.
HEADS_SHARE = 0.35
STANDING_SHARE = 0.35
# The characters of a row, about: short lines are joined up to it, a line of twice as many cut.
ROW_CHARS = 160
# From this length on a quoted value or an answer that reads as one text is a running text:
# whole or not there (:func:`reads_as_text`).
TEXT_CHARS = 2 * ROW_CHARS
# A value, a record or an item of a list up to this long is never parted, nor is a block of
# code up to that one: a condition with what it sets, in each of its branches.
TOGETHER_CHARS = 640
BLOCK_CHARS = 400
# A listing of code or a table inside one value is no running text past this: its rows are its
# lines.
CODE_CHARS = 4_000
# What the running texts the section's claims speak of take before any other row: a share of
# the pool, or a few thousand characters where the pool is small, and never more than a third
# of it. How many of the claims speak of such a text at least, and how many texts are weighed.
OWN_TEXTS_SHARE = 0.05
OWN_TEXTS_CHARS = 4_000
OWN_TEXTS_MOST = 0.35
OWN_CLAIMS = 2
# How many values of a text a claim states that speaks of it, or one phrase it quotes; the
# claims counted to a value.
VALUES_OF_A_TEXT = 3
CLAIMS_COUNTED = 200
TEXTS_WEIGHED = 400
# The characters of a text's beginning that name it where it is not shown, how many places of a
# request are named so, and what they may take together.
TEXT_BEGINS_CHARS = 60
TEXTS_NAMED = 40
TEXTS_NAMED_LEAST = 3
TEXTS_NAMED_SHARE = 0.03
# The entries of one detonation named in the line under the section's claims.
CITED_NAMED = 40
# The characters of what a list is a list of, said again before a row taken out of it.
LIST_HEAD_CHARS = 260
# How far a list may stand behind the beginning of the record that says so.
RECORD_CHARS = 2_000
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
# And a row of code that compares with a constant or asks a call about a text, in a function a
# claim names, or that calls a function a claim names: what decides, and who calls what the
# section is about.
DECIDES = 2.0
# How the heading of such code says how many of these rows it leaves out.
DECIDING_LEFT = (
    "{count:,} left out that compare with a constant, ask a call about a text or call a function "
    "a claim names"
)

# The mark of text left out between two rows.
LEFT_OUT = "[…]"
# How the note on the values a claim quotes begins (``composer._where_quoted``).
WHERE_QUOTED_LEAD = "the run's evidence: "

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
# An escape of a line break or a tab, and a written-out character: no letters of a text.
_ESCAPES_RE = re.compile(r"(?<!\\)\\+[nrt](?![a-z]{3})|\\x5[cf]")
_RUN_BEGINS_RE = re.compile(r"(?:\A|[\s(,=\[{:])\\*(?:\"[^\"]{40,}|'[^']{40,})\Z")
# A character a quoted value writes out.
_ESCAPE_RE = re.compile(r'\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[nrt"])')
# A quote that begins or ends a value: one no backslash escapes.
_QUOTE_RE = re.compile(r'(?<!\\)(?:\\\\)*+"')
# The front of an escape a cut would part from its rest.
_SPLIT_ESCAPE_RE = re.compile(r"(?:\A|[^\\])(?:\\\\)*(\\(?:x[0-9a-fA-F]?|u[0-9a-fA-F]{0,3})?)\Z")
# One value of the note on what a claim quotes, what the note says of it and the entries it
# names, each with its source; and the note with every one of them.
_NAMED_ENTRY = r"[^\s,;()]++(?: \([^()]*+\))?"
_HOLDER = rf'"(?:[^"\\]|\\.)*+"(?: \([^()]*+\))? is in {_NAMED_ENTRY}(?:, {_NAMED_ENTRY})*+'
_HOLDERS_RE = re.compile(rf"({_HOLDER}(?:; {_HOLDER})*+)\)")
_NAMED_RE = re.compile(r"(?:\A|, )([^\s,;()]++)")
_MENTION_RE = re.compile(r"\w[\w./:-]*+")
_HOLDER_RE = re.compile(
    rf'"(?:[^"\\]|\\.)*+"(?P<more> \([^()]*+\))? is in '
    rf"(?P<where>{_NAMED_ENTRY}(?:, {_NAMED_ENTRY})*+)"
)
# A letter or digit of any script, or one a quoted value writes as an escape, a pair of halves too.
_LETTER_RE = re.compile(
    r"(?<!\\)\\++u(?:(d[89ab][0-9a-f]{2})\\++u(d[c-f][0-9a-f]{2})|(?!d[89a-f])([0-9a-f]{4}))"
    r"|[^\W_]"
)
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
# A quoted value from its first quote to its last, on one line.
_VALUE_SPAN = r'(?<![^\s(\[{:,=<>|])"(?:[^"\\\n]|\\.)*+"(?=[\s,;:)\]}|@<.]|\Z)'
_VALUE_RE = re.compile(_VALUE_SPAN)
# A row of code that compares with a constant which is not zero, on either side: a number, a
# character, a text or a name in capitals that is no place of the program's; that is a case of a
# switch; or that uses what a call answers it hands a text, as a comparison of texts is written.
_CONSTANT = (
    r"(?:-?(?:0[xX]0*[1-9a-fA-F][0-9a-fA-F]*+|(?=[0-9.]*[1-9])[0-9][0-9.]*+(?:[eE]-?[0-9]++)?+)"
    r"[uUlLfF]{0,3}+\b|[LuU]?(?:'(?!\\0')[^'\n]{1,10}'|\"[^\"\n]{0,200}\")"
    r"|(?!NULL\b|FALSE\b|(?:PTR_)?[A-Z]+_[0-9a-fA-F]{6,}\b)[A-Z][A-Z0-9_]{2,}\b)"
)
_CAST = r"(?:\([\w ]{1,40}\*{0,3}\) ?)?"
_COMPARES_RE = re.compile(
    rf"(?:[=!]=|(?<![<>-])[<>]=?(?![<>=])) ?{_CAST}{_CONSTANT}(?![\w.]*>)"
    rf"|(?:\(|&&|\|\||\breturn) ?{_CONSTANT} ?(?:[=!]=|[<>]=?(?![<>=]))"
    rf"|\bcase [^\s:][^:\n]{{0,60}}:|(?:[=(!]|&&|\|\||\breturn) ?{_CAST}[\w.]++\([^;\"]{{0,200}}\""
)
# And one that hands a call a text at all: what a program prints or opens.
_HANDS_A_TEXT_RE = re.compile(r"\w\([^;\"]{0,200}\"")
_CALLED_RE = re.compile(r"(?<![\w.])([\w.]++)\(")
# What a long line is parted by: its values, its brackets and the marks its parts end with.
_LINE_PARTS_RE = re.compile(
    rf"(?P<value>{_VALUE_SPAN})|[\[{{\]}}]|(?<= )\|(?= )|: |[;,](?= |[\"{{\[])"
)
_BRACKETS_RE = re.compile(rf"(?P<value>{_VALUE_SPAN})|[\[{{\]}}]")
_COUNTED_RE = re.compile(r"\d[\d,]* of [\d,]+[^()]{0,60}\)\Z")
# Where a line of a text ends, written out or as it is (a run of backslashes is read once, from
# its first); where one text runs into the next with nothing between them; and the marks a
# script is full of.
_LINE_ENDS_RE = re.compile(r"(?:(?<!\\)\\++[nr])+|[\r\n]+")
_JOINS_RE = re.compile(r"[a-z0-9)\]][A-Z][a-z]|[)\]][a-z]")
_SCRIPT_MARKS_RE = re.compile(r"[;{}|$]")
_SPACES_RE = re.compile(r"\s+|(?:(?<!\\)\\++[nrt])+")
_CODE_END_RE = re.compile(r"[;{}]\s*(?://.*)?\Z")
_WORDS_RE = re.compile(r"(?<![A-Za-z])[A-Za-z]{2,}+[,.:;]?(?: ++[A-Za-z(\"']{2,}+[,.:;)\"']*+){3}")
# A value of a table's row, whatever it is.
_CELL_RE = re.compile(r"[\w.$@%+-]+")
# What parts the columns of a row (a tab as it is or written out) or numbers it, and a setting,
# which is none.
_COLUMNS_RE = re.compile(
    r"[|\t]|(?<!\\)\\t|\S {2,}\S|\A\W*+(?:0x)?(?=[A-Fa-f]*+\d)[\dA-Fa-f]{4,}+\b"
)
_SETTING_RE = re.compile(r"\s*+[\w.-]++\s*+=")
# A line that opens a block and says of itself nothing: what it belongs to stands before it.
_BARE_OPENER_RE = re.compile(r"\W*[A-Za-z]+\W*[{(\[]\Z")
# An option alone on its line: what it does stands on the next.
_OPTION_ALONE_RE = re.compile(r"(?:--?|/)[A-Za-z?][\w?-]*(?:[ =][<\[]?[\w.-]+[>\]]?)?:?\Z")
# The detonation a passage of the platform's names, by its number or its short name.
_DETONATION_RE = re.compile(
    r"\bdetonation (\d+)\b|\bdetonation d(\d+)\b|(?<![\w/])d(\d+)/[a-z]+:\d"
)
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
        said = self.noted(text.replace(f" {LEFT_OUT}", "\n")) if self.noted is not None else ""
        return self._held_elsewhere(said, 0)

    @cached_property
    def whole(self) -> str:
        """The line as a selection shows it whole: every word of the claim and of its evidence,
        and of the note on its quoted values what the claim does not say itself."""
        return self._held_elsewhere(self.line, len(self.words))

    def _held_elsewhere(self, said: str, start: int) -> str:
        """``said`` without the quoted values its note places in an entry the claim cites. A value
        other entries alone hold stays, and so does one the note says more of."""
        lead = f" ({WHERE_QUOTED_LEAD}"
        at = said.find(lead, start)
        note = _HOLDERS_RE.match(said, at + len(lead)) if at >= 0 else None
        if note is None:
            return said
        cites = {name.rstrip("./:-") for name in _MENTION_RE.findall(self.words)}
        kept = [
            one.group()
            for one in _HOLDER_RE.finditer(note.group(1))
            if one["more"] or cites.isdisjoint(_NAMED_RE.findall(one["where"]))
        ]
        left = f"{lead}{'; '.join(kept)})" if kept else ""
        return said[:at] + left + said[note.end() :]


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
    """What a section would be shown whole. ``standing`` is the text every request holds,
    ``asked`` a question about the material: what it names counts as what a claim states, and
    ``task`` what the section is asked to write: a claim in its words counts more."""

    claims: Sequence[Claim] = ()
    answers: Sequence[Answer] = ()
    pack: str = ""
    facts: Sequence[str] = ()
    elsewhere: Sequence[Elsewhere] = ()
    standing: str = ""
    asked: str = ""
    task: str = ""
    # The detonation each sandbox entry was recorded in (``d1``, ``d2``), by the entry's id;
    # empty where the run has one alone. And whether an entry can be opened from the request.
    detonations: Mapping[str, str] = field(default_factory=dict)
    reads: bool = False

    @cached_property
    def marked_pack(self) -> str:
        """The pack, each line of an entry of the job's own detonation saying so: a line of a
        later one opens with it."""
        if not self.detonations:
            return self.pack
        return "\n".join(self.marked(line) for line in self.pack.split("\n"))

    @cached_property
    def marked_answers(self) -> list[Answer]:
        """The answers, the heading of one of a sandbox entry saying its detonation."""
        return [
            replace(answer, head=f"{answer.head} ({mark})")
            if (mark := _origin(self, answer.head))
            else answer
            for answer in self.answers
        ]

    def marked(self, line: str) -> str:
        """``line`` of the pack with the detonation its entry was recorded in."""
        found = ENTRY_ID_RE.search(line[:24])
        mark = self.detonations.get(found.group(0), "") if found else ""
        if not mark or _DETONATION_RE.match(line[line.find("]") + 2 :]):
            return line
        assert found is not None
        end = line.find("] ", found.end())
        return line if end < 0 else f"{line[: end + 2]}({mark}) {line[end + 2 :]}"

    def cited_detonations(self, shown: Selection) -> str:
        """Which detonation each sandbox entry the claims shown cite was recorded in, one line."""
        if not self.detonations:
            return ""
        by: dict[str, dict[str, None]] = defaultdict(dict)
        for line in (*shown.claims, *shown.openings):
            for found in ENTRY_ID_RE.finditer(line):
                if mark := self.detonations.get(found.group(0)):
                    by[mark].setdefault(found.group(0))
        if not by:
            return ""
        said = "; ".join(
            f"{mark}: {', '.join(sorted(ids)[:CITED_NAMED])}"
            + (f" and {len(ids) - CITED_NAMED:,} more" if len(ids) > CITED_NAMED else "")
            for mark, ids in sorted(by.items())
        )
        return f"- The detonation each sandbox entry cited here was recorded in: {said}"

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

        return bool(
            shown.openings
            or shown.unnamed
            or shown.hidden
            or shown.facts
            # An answer shown by all its rows has its text without the indentation.
            or any(given is not None and (given[1] or not given[0]) for given in shown.answers)
            or _filled(shown.pack) != _filled(self.marked_pack)
        )


@dataclass(frozen=True)
class OwnText:
    """A running text the section's claims are about that is not shown: what it is, its entry,
    and the text, by which a reader of the entry tells whether it holds it whole."""

    said: str
    entry: str
    text: str = field(default="", repr=False)

    def stands_in(self, answer: str) -> bool:
        """Whether ``answer`` holds the text whole, however either is escaped."""
        letters = _letters(self.text)[0]
        if not letters:
            return _same(self.text) in " ".join(answer.split())
        return letters in _letters(answer)[0]


@dataclass
class Selection:
    """What is shown of a :class:`Material`.

    ``claims`` are lines; ``answers`` hold, for each answer, ``None`` where it is shown whole,
    else its rows (``""`` for none) and the note its heading ends with, ``hidden`` the places of
    those not named either, which ``unheaded`` counts; ``facts`` the facts cut to rows, by their
    place; ``elsewhere`` the lines of the run's other claims, and ``unlisted`` the count of the
    rest. ``denied`` are the values a claim shown denies something of. ``own_left`` are the
    running texts the section's claims are about that found no room. ``pack_held`` is ``pack``
    without a word the selection adds, for a reader that takes a line for what its entry says.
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
    own_left: list[OwnText] = field(default_factory=list)
    pack_held: str = ""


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


def _letters(text: str) -> tuple[str, list[int], list[int]]:
    """The letters and digits of ``text``, of any script, in lower case, and where each begins
    and ends: one written as an escape is longer than itself."""
    low = text.lower()
    if len(low) != len(text):  # a letter whose lower case is two
        low = "".join(c.lower()[0] for c in text)
    # The Greek letter that is written in another way at the end of a word.
    plain = _ESCAPES_RE.sub(lambda m: " " * len(m.group()), low.replace("ς", "σ"))
    letters, begins, ends = [], [], []
    for found in _LETTER_RE.finditer(plain):
        letter, (high, half, one) = found[0], found.groups()
        if one:
            letter = chr(int(one, 16)).lower()[0].replace("ς", "σ")
        elif high:
            letter = chr(
                0x10000 + ((int(high, 16) & 0x3FF) << 10) + (int(half, 16) & 0x3FF)
            ).lower()
        if letter.isalnum():
            letters.append(letter)
            begins.append(found.start())
            ends.append(found.end())
    return "".join(letters), begins, ends


def _same(text: str) -> str:
    """What two spellings of one text share: its letters, or the text itself where it has none."""
    return _letters(text)[0] or " ".join(text.split())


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
        letters, begins, ends = _letters(text)
        starts = {letters[at : at + _GRAM] for at in range(len(letters) - _GRAM + 1)}
        found = []
        for start in starts & self.by_start.keys():
            for quoted in self.by_start[start]:
                at = letters.find(quoted)
                if at >= 0:
                    found.append((quoted, begins[at], ends[at + len(quoted) - 1]))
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
        end, broken = width, 0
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
            # A listing written on one line is parted at a line of its own where one ends near.
            for line_end in _LINE_ENDS_RE.finditer(ahead, end // 2, min(len(ahead), end + 4)):
                if line_end.end() <= end:
                    broken = line_end.end()
            if broken:
                end = broken
        yield text[at : at + end]
        at += end
        width = 2 * ROW_CHARS
    if at < len(text):
        yield text[at:]


def reads_as_text(value: str) -> bool:
    """Whether a long value is one text a reader takes as a whole: a usage text, a note, a
    script, a configuration, a report of a tool.

    Its lines are short; or it is written in words; or it has the marks of a script. A run of a
    program's texts with nothing between them is none of these; a long listing of code and a
    long table are read by their lines, and so is any text past :data:`LONG_FACT_CHARS`, of
    which all or nothing would be nothing.
    """
    if len(value) > LONG_FACT_CHARS:
        return False
    ends = len(_LINE_ENDS_RE.findall(value))
    if len(value) > CODE_CHARS:
        lines = [line for line in _LINE_ENDS_RE.split(value) if line.strip()]
        if sum(bool(_CODE_END_RE.search(line)) for line in lines) > len(lines) * 0.4:
            return False
        if _is_table(lines):
            return False
    if ends >= 3 and len(value) <= 200 * (ends + 1):
        return True
    hundreds = len(value) / 100
    spaces = len(_SPACES_RE.findall(value))
    if spaces >= 10 * hundreds and len(_JOINS_RE.findall(value)) <= 0.5 * hundreds:
        return True
    return spaces >= 3 * hundreds and len(_SCRIPT_MARKS_RE.findall(value)) >= 2 * hundreds


def _is_table(lines: Sequence[str]) -> bool:
    """Whether most of ``lines`` are rows of columns, of a few shapes, and few are written in
    words. The lines of a configuration or a script are of a few shapes too, and are no rows."""
    if sum(bool(_WORDS_RE.search(line)) for line in lines) >= len(lines) * 0.5:
        return False
    rows = (
        (line.count(",") > 1 or line.count(";") > 1 or _COLUMNS_RE.search(line))
        and not _SETTING_RE.match(line)
        for line in lines
    )
    if sum(map(bool, rows)) <= len(lines) * 0.5:
        return False
    return len({_CELL_RE.sub("w", line) for line in lines}) <= len(lines) * 0.25


def _is_code(lines: Sequence[str]) -> bool:
    return sum(bool(_CODE_END_RE.search(line)) for line in lines) > len(lines) * 0.25


def _body_is_text(body: str) -> bool:
    """Whether a whole answer is one running text, with no quotes of its own around it. One past
    :data:`LONG_FACT_CHARS` is a report read by its rows: all or nothing would be nothing."""
    if not TEXT_CHARS <= len(body) <= LONG_FACT_CHARS or body.lstrip()[:1] in ("{", "[", '"'):
        return False
    lines = [line for line in body.split("\n") if line.strip()]
    if len(lines) < 3 or _is_code(lines) or len(body) > 200 * (body.count("\n") + 1):
        return False
    return sum(bool(_WORDS_RE.search(line)) for line in lines) >= len(lines) * 0.5


@dataclass(frozen=True)
class _Piece:
    """One row as it is cut out of a text: whether it is a running text, and what the list it
    stands in is a list of."""

    text: str
    whole: bool = False
    head: str = ""


def _long_line(line: str, quoted: _Quoted) -> Iterator[_Piece]:
    """The rows of one long line, none ending inside a value, a record or an item of a list that
    is up to :data:`TOGETHER_CHARS` long; a running text is a row of its own."""
    # Where a row may end, and the values that are rows of their own, by where they begin.
    ends: list[int] = []
    alone: dict[int, tuple[int, bool]] = {}
    # The open brackets with where each one's own record begins; what a list is a list of, from
    # where on it is.
    opened: list[int] = []
    heads: list[tuple[int, str]] = [(0, "")]
    # What stood before each open bracket, which holds again behind the one that closes it.
    around: list[str] = []
    item = after = 0
    last_alone = -1

    def _together(start: int) -> None:
        while ends and ends[-1] > start:
            ends.pop()

    for found in _LINE_PARTS_RE.finditer(line):
        at, end, mark = found.start(), found.end(), found.group()
        if found["value"]:
            if len(mark) >= TEXT_CHARS and (
                (text := reads_as_text(mark)) or len(mark) > TOGETHER_CHARS
            ):
                alone[at] = end, text
                last_alone = at
                item = end
            after = end
        elif mark in "[{":
            before = line[opened[-1] : at] if opened and at - opened[-1] <= RECORD_CHARS else ""
            opened.append(at)
            around.append(heads[-1][1])
            if mark == "[" and before.startswith("{"):
                name = before[1:].strip().removesuffix(":")
                if len(name) > LIST_HEAD_CHARS:
                    named = _DETONATION_RE.search(name)
                    name = named.group() if named else ""
                heads.append((end, name))
            else:
                heads.append((end, heads[-1][1]))
            item = max(item, at) if mark == "[" else item
        elif mark in "]}":
            if opened:
                start = opened.pop()
                if end - start <= TOGETHER_CHARS and last_alone < start:
                    _together(start)
                heads.append((end, around.pop()))
        elif mark == "|":
            if at - item <= TOGETHER_CHARS:
                _together(item)
            ends.append(end + 1)
            item = after = end + 1
        elif mark == ": ":
            said = line[after:at].strip(" ;,|)")
            listed = _COUNTED_RE.search(line[max(0, at - 90) : at])
            if len(said) <= LIST_HEAD_CHARS and (
                listed or (line[end : end + 1] == '"' and re.search(r"\d", said))
            ):
                heads.append((end, line[after:at].strip(" ;,|")))
            after = end
        else:
            ends.append(end)
            after = end
    yield from _parted(line, ends, alone, heads, quoted)


def _parted(
    line: str,
    ends: Sequence[int],
    alone: Mapping[int, tuple[int, bool]],
    heads: Sequence[tuple[int, str]],
    quoted: _Quoted,
) -> Iterator[_Piece]:
    """``line`` cut at ``ends`` and around the values that stand ``alone``, short parts joined."""
    cuts = sorted({*ends, *alone, *(end for end, _text in alone.values()), len(line)} - {0})
    start = begun = place = 0

    def _head(at: int) -> str:
        nonlocal place
        while place + 1 < len(heads) and heads[place + 1][0] <= at:
            place += 1
        return heads[place][1]

    for cut in cuts:
        size, own = cut - begun, alone.get(begun)
        if own is None and size <= TOGETHER_CHARS and cut - start <= ROW_CHARS:
            begun = cut
            continue
        if begun > start:
            yield _Piece(line[start:begun], head=_head(start))
        start = begun
        if own is not None:
            if own[1]:
                yield _Piece(line[begun:cut], True, _head(begun))
            else:
                head = _head(begun)
                yield from (_Piece(part, head=head) for part in _cut_run(line[begun:cut], quoted))
            start = cut
        elif size > TOGETHER_CHARS:
            head = _head(begun)
            yield from (_Piece(part, head=head) for part in _cut_run(line[begun:cut], quoted))
            start = cut
        elif size > ROW_CHARS:
            yield _Piece(line[begun:cut], head=_head(begun))
            start = cut
        begun = cut
    if start < len(line):
        yield _Piece(line[start:], head=_head(start))


def _blocks(lines: Sequence[str]) -> dict[int, int]:
    """The blocks of ``lines`` up to :data:`BLOCK_CHARS` long, the outermost ones, by their
    first line and their last: a condition with what it sets, in every branch of it, and a
    record with its fields; an option alone on its line with the line that says what it does."""
    before = [0]
    for line in lines:
        before.append(before[-1] + len(line) + 1)
    found: dict[int, int] = {}
    closed: dict[int, int] = {}
    opened: list[int] = []
    for at, line in enumerate(lines):
        if _OPTION_ALONE_RE.match(line) and at + 1 < len(lines):
            if not lines[at + 1].startswith(("-", "/")):
                found[at] = at + 1
        plain = _VALUE_RE.sub("", line) if '"' in line else line
        alone = len(plain) == 1
        # Read once a line: a line can hold as many brackets as characters.
        bare = at > 0 and (alone or _BARE_OPENER_RE.match(plain) is not None)
        for mark in re.findall(r"[\[{(\])}]", plain):
            if mark in "[{(":
                start = at
                if closed.get(at) is not None:
                    start = closed[at]
                elif bare:
                    start = closed.get(at - 1, at - 1 if alone else at)
                opened.append(start)
            elif opened:
                start = opened.pop()
                if before[at + 1] - before[start] <= BLOCK_CHARS:
                    closed[at] = start
                    if start < at:
                        found[start] = at
                else:
                    closed.pop(at, None)
    return found


def _named_openers(lines: Sequence[str]) -> list[str]:
    """What each line's list is a list of: the name the innermost open bracket stands behind."""
    out: list[str] = []
    opened: list[str] = []
    for line in lines:
        out.append(next((name for name in reversed(opened[-3:]) if name), ""))
        # A line can close one record and open the next.
        name, after = "", 0
        for found in _BRACKETS_RE.finditer(line):
            between = line[after : found.start()].strip()
            if found["value"]:
                name = found.group() if len(found.group()) < ROW_CHARS else ""
            elif found.group() in "[{":
                opened.append(name if between == ":" else "")
                name = ""
            else:
                if opened:
                    opened.pop()
                name = ""
            after = found.end()
    return out


def rows_of(text: str, quoted: _Quoted) -> Iterator[_Piece]:
    """The rows of ``text``: its lines, short ones joined and those of a short block too, a long
    one parted where its parts end. An answer that is one running text is one row."""
    if "\n" in text and _body_is_text(text):
        yield _Piece(text.strip("\n"), True)
        return
    lines = [line for raw in text.split("\n") if (line := raw.strip())]
    blocks = _blocks(lines) if len(lines) > 1 else {}
    named = _named_openers(lines) if len(lines) > 1 else [""]
    held, head, at = "", "", 0
    while at < len(lines):
        line = lines[at]
        last = blocks.get(at, at)
        if last == at and len(line) > 2 * ROW_CHARS:
            if held:
                yield _Piece(held, head=head)
                held = ""
            yield from (
                piece if piece.head else _Piece(piece.text, piece.whole, named[at])
                for piece in _long_line(line, quoted)
            )
            at += 1
            continue
        part = "\n".join(lines[at : last + 1])
        if held and len(held) + len(part) > ROW_CHARS:
            yield _Piece(held, head=head)
            held = ""
        if not held:
            head = named[at]
        held += part + "\n"
        at = last + 1
    if held:
        yield _Piece(held, head=head)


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
        self.gone: set[int] = set()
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
        # In one order: a set's own differs between processes, and so would the last digit.
        for value in sorted(told):
            if value in self.shown:
                continue
            self.shown.add(value)
            less = self.weight(value) * (1 - self.again)
            for at in self.units.pop(value, ()):
                self.worth[at] -= less

    def taken(self, room: int, *, least: int = 0) -> tuple[list[int], int]:
        """The units taken, in the order they were, and the room they leave."""
        queue = [(-self._gain(at), at) for at in range(len(self.told)) if at not in self.gone]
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
            self.gone.add(at)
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


def _opened(claim: Claim) -> str:
    """The opening of ``claim``, the mark behind it where text is left out: never a later part of
    it, which without what stands before it says another thing."""
    text = " ".join(claim.words.split())
    first = opening(text, OPENING_CHARS)
    return text if first == text else f"{first[:-1]} {LEFT_OUT}"


def _whole(material: Material, out: Selection) -> list[str]:
    """Every claim of the section whole, with which claim that is none of them denies something
    of it."""
    denials = material.denials
    for _says, denies in denials.sides[: len(material.claims)]:
        out.denied |= denies
    return [
        claim.whole + denials.mark(at, None, out.denied) for at, claim in enumerate(material.claims)
    ]


def _claims(material: Material, room: int, stated: set[str], out: Selection) -> int:
    """The section's claims within ``room``, onto ``out``; the characters they take."""
    claims, denials = material.claims, material.denials
    told = [values(claim.whole) | _stated(claim.words) for claim in claims]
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
    task = {word.lower() for word in _WORD_RE.findall(material.task)}
    in_task = [
        task & {word.lower() for word in _WORD_RE.findall(c.read or c.words)} for c in claims
    ]
    using = Counter(word for words in in_task for word in words)
    few = {word for word, count in using.items() if count < len(claims) ** FEW_CLAIMS}
    more = {
        at: DENIES * any(value in asserted for value in sides[at][1])
        + TASK_WORD * sum(math.log(len(claims) / using[word]) for word in sorted(words & few))
        for at, words in enumerate(in_task)
    }
    cover = _Cover(
        [
            held | {f"w:{word.lower()[:7]}" for word in _WORD_RE.findall(claim.whole)}
            for claim, held in zip(claims, told, strict=True)
        ],
        [len(claim.whole) + 1 + mark for claim, mark in zip(claims, marks, strict=True)],
        _weight,
        lead=150,
        more=more,
    )
    spared = room - _labels_room(claims, room)[0] - LEAST_OPENINGS_CHARS
    # The openings take no more than all of them are long.
    openings = sum(min(len(_opening_line(c, _opened(c))), len(c.whole)) + 1 for c in claims)
    whole, _left = cover.taken(min(max(int(room * WHOLE_CLAIMS_SHARE), room - openings), spared))
    kept = set(whole)
    shown = {value for at in kept for value in told[at]}
    denied = out.denied
    for at in kept:
        denied |= sides[at][1]
    # One that is denied something of in nothing shown whole says which claim holds it.
    out.whole_claims = {claims[at].label for at in kept}
    out.claims = [claims[at].whole + denials.mark(at, None, denied) for at in sorted(kept)]
    used = sum(len(line) + 1 for line in out.claims)
    others = [at for at in range(len(claims)) if at not in kept]
    labels_room, kinds_room = _labels_room([claims[at] for at in others], room)
    left = room - used - labels_room

    def _order(at: int) -> tuple[bool, float, int]:
        # Another analyst's word on a thing already shown, then what counts most beside it.
        new = told[at] - shown
        beside = new and any(
            value in shown and stating[value] != {claims[at].agent} for value in told[at] - new
        )
        return not beside, -cover.worth[at], at

    lines: dict[int, str] = {}
    spare = max(0, int(room * NOTES_SHARE) - kinds_room)
    for at in sorted(others, key=_order):
        text = _opened(claims[at])
        line = _opening_line(claims[at], text)
        said = claims[at].notes(text) + denials.mark(at, text, denied)
        noted = min(spare, len(said) + len(claims[at].mark))
        takes = len(line) + len(said) + 1 - noted
        if takes <= left:
            left, spare = left - takes, spare - noted
            lines[at] = line + said
            denied.update(denials.shown(at, text)[1])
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
    # Whether it is a running text, and what the list it stands in is a list of.
    whole: bool = False
    head: str = ""
    # Whether it is code that decides, which the heading counts, and whether it counts as much
    # (:data:`DECIDES`): so does a row that hands a call a text, in a function a claim names.
    decides: bool = False
    counts: bool = False

    @property
    def more(self) -> float:
        """What it counts beside its values: the first row of a unit, where a run begins, and
        code that decides or hands a call a text."""
        begins = RUN_BEGINS if not self.whole and _RUN_BEGINS_RE.search(self.text) else 0.0
        more = begins + DECIDES * self.counts
        return more if self.place else FIRST_ROW + more

    @property
    def key(self) -> tuple[str, int]:
        return self.kind, self.unit


@dataclass(frozen=True)
class _TextLeft:
    """A running text of a unit: where it stands, how long it is and how long its row, what it
    begins with, how many of the section's claims speak of it, and the row that holds it where
    one can."""

    unit: tuple[str, int]
    place: int
    chars: int
    size: int
    begins: str
    same: int
    claims: int
    row: _Row | None
    text: str = field(default="", repr=False)

    @property
    def said(self) -> str:
        return f'a text of {self.chars:,} characters that begins "{self.begins}"'

    def named(self, entry: str, reads: bool, elsewhere: bool) -> str:
        """What its place says where it is not shown."""
        if elsewhere:
            return f"[{self.said} stands whole elsewhere in this request]"
        where = f", in {entry}" if entry else ""
        call = f': read_evidence {{"evidence_id": "{entry}"}}' if entry and reads else ""
        return f"[not shown, {self.said}{where}{call}]"


def _text_chars(text: str) -> int:
    """How long a running text is, without the quotes and the escapes it is written with."""
    quoted = len(text) > 1 and text[0] == text[-1] == '"'
    return len(_ESCAPE_RE.sub(" ", text[1:-1])) if quoted else len(text)


def _text_begins(text: str) -> str:
    """The first words of a running text, as a quoted value can hold them."""
    plain = " ".join(_SPACES_RE.sub(" ", text[: 4 * TEXT_BEGINS_CHARS].lstrip('"')).split())
    return re.sub(r'[\\"]+', " ", str(opening(plain, TEXT_BEGINS_CHARS))).strip()


class _Pool:
    """The rows of the units not shown whole, the best of them held (:data:`POOL_ROOMS`)."""

    def __init__(
        self,
        room: int,
        quoted: _Quoted,
        weight: Callable[[str], float],
        spoken: Callable[[Collection[str]], int] = lambda told: 0,
        places: Collection[str] = (),
    ) -> None:
        self.room, self.quoted, self.weight = max(0, room) * POOL_ROOMS, quoted, weight
        self.spoken, self.most = spoken, max(0, room)
        # What the claims name: a call of a function among it counts more.
        self.places = places
        self.count: Counter[tuple[str, int]] = Counter()
        self.deciding: Counter[tuple[str, int]] = Counter()
        self.first: dict[tuple[str, int], _Row] = {}
        self.marks: dict[tuple[str, int], str] = {}
        self.texts: list[_TextLeft] = []
        # The running texts of what is shown whole beside the pool.
        self.stand: Counter[int] = Counter()
        self.held: list[tuple[float, int, _Row, frozenset[str]]] = []
        self.chars = 0
        self.seen = 0

    def stands(self, text: str) -> None:
        """Take note of the running texts of ``text``, which is shown whole."""
        if len(text) >= TEXT_CHARS:
            self.stand.update(
                hash(_same(piece.text)) for piece in rows_of(text, self.quoted) if piece.whole
            )

    def _told(self, text: str) -> frozenset[str]:
        told = _told(text)
        told.update(f"p:{quoted}" for quoted, _a, _b in self.quoted.within(text))
        return frozenset(told)

    def _decides(self, row: str, named: bool) -> bool:
        """Whether a row of code compares with a constant or asks a call about a text, in a
        function a claim names, or calls a function a claim names, by its address or its name."""
        return (named and _COMPARES_RE.search(row) is not None) or any(
            _value(name) in self.places for name in _CALLED_RE.findall(row)
        )

    def add(self, kind: str, unit: int, text: str, mark: str = "", named: int = 0) -> None:
        inside = False
        self.marks[kind, unit] = mark
        code = kind == "answer" and _is_code([x for x in text.split("\n") if x.strip()])
        for place, piece in enumerate(rows_of(text, self.quoted)):
            row, begins = piece.text, inside
            if kind != "answer":
                inside ^= len(_QUOTE_RE.findall(row)) % 2 == 1
            self.count[kind, unit] += 1
            told = self._told(row)
            decides = code and self._decides(row, named > 0)
            counts = decides or (code and named > 0 and _HANDS_A_TEXT_RE.search(row) is not None)
            self.deciding[kind, unit] += decides
            unit_row = _Row(
                kind, unit, place, row, begins, inside, piece.whole, piece.head, decides, counts
            )
            if not place and not piece.whole:
                self.first[kind, unit] = unit_row
            if piece.whole and len(self.texts) < TEXTS_WEIGHED:
                self.texts.append(
                    _TextLeft(
                        (kind, unit),
                        place,
                        _text_chars(row),
                        len(row),
                        _text_begins(row),
                        hash(_same(row)),
                        self.spoken(told),
                        unit_row if len(row) <= self.most else None,
                        row,
                    )
                )
            if len(row) > self.most:
                continue
            worth = sum(self.weight(value) for value in told) + unit_row.more
            self.seen += 1
            heapq.heappush(self.held, (worth / (len(row) + 40), -self.seen, unit_row, told))
            self.chars += len(row)
            while self.chars > self.room and self.held:
                self.chars -= len(heapq.heappop(self.held)[2].text)

    def size(self, row: _Row) -> int:
        """What a row takes where it is shown: a break, and the mark of what may be left out."""
        quotes = row.begins_quoted + row.ends_quoted
        if self.count[row.key] == 1:
            return len(row.text) + 1
        mark = self.marks[row.key]
        return len(row.text) + 6 + quotes + (len(mark) + 3 if mark else 0)

    def taken(
        self,
        room: int,
        shown: set[str],
        own: Sequence[_Row],
        named: Callable[[_TextLeft, bool], str],
        frame: int,
    ) -> _Shown:
        """The rows ``room`` holds, the running texts of ``own`` before any other."""
        held = sorted(self.held, key=lambda row: -row[1])
        rows = [row for _worth, _seen, row, _told_ in held]
        out = _Shown(self, named, room, frame)
        for row in own:
            out.add(row, own=True)
            shown |= self._told(row.text)
        cover = _Cover(
            [told for _worth, _seen, _row, told in held],
            [self.size(row) for row in rows],
            self.weight,
            lead=36,
            again=SHOWN_AGAIN,
            more={at: row.more for at, row in enumerate(rows)},
            shown=shown,
        )
        forced = {(row.key, row.place) for row in own}
        cover.gone = {at for at, row in enumerate(rows) if (row.key, row.place) in forced}
        # What a list is a list of, the first row of a unit and the names of the texts left out
        # are counted once the rows are known; the room they leave is filled again.
        for _ in range(3):
            left = room - out.length()
            if left <= 200:
                break
            took = cover.taken(left, least=200)[0]
            if not took:
                break
            for at in took:
                out.add(rows[at])
            out.fit(room)
        shown |= cover.shown
        return out


class _Shown:
    """The rows taken of each unit, and what they take where they stand."""

    def __init__(
        self, pool: _Pool, named: Callable[[_TextLeft, bool], str], room: int, frame: int
    ) -> None:
        self.pool, self.named, self.frame = pool, named, frame
        self.rows: dict[tuple[str, int], dict[int, _Row]] = defaultdict(dict)
        self.order: list[_Row] = []
        self.sizes: dict[tuple[str, int], int] = {}
        self.texts: dict[tuple[str, int], dict[int, _TextLeft]] = defaultdict(dict)
        for text in pool.texts:
            self.texts[text.unit][text.place] = text
        # The places that say what is left out there: those the claims speak of most.
        most = int(room * TEXTS_NAMED_SHARE / (3 * TEXT_BEGINS_CHARS))
        most = min(TEXTS_NAMED, max(TEXTS_NAMED_LEAST, most))
        ranked = sorted(pool.texts, key=lambda text: (-text.claims, -text.size))
        self.says = {(text.unit, text.place) for text in ranked[:most]}
        self.whole = Counter(pool.stand)

    def add(self, row: _Row, *, own: bool = False) -> None:
        unit = self.rows[row.key]
        unit[row.place] = row
        if not own:
            self.order.append(row)
        if text := self.texts.get(row.key, {}).get(row.place):
            self.whole[text.same] += 1
        # A row of the pack or of a long fact stands behind the words that name its line.
        first = self.pool.first.get(row.key)
        if row.kind != "answer" and first is not None:
            unit.setdefault(0, first)
        self.sizes.pop(row.key, None)

    def _drop(self, row: _Row) -> None:
        unit = self.rows[row.key]
        if not row.place and row.kind != "answer" and len(unit) > 1:
            # It names the line the others stand in, and goes with the last of them.
            return
        if unit.pop(row.place, None) is None:
            return
        if text := self.texts.get(row.key, {}).get(row.place):
            self.whole[text.same] -= 1
        if set(unit) == {0} and row.kind != "answer":
            unit.clear()
        if not unit:
            del self.rows[row.key]
        self.sizes.pop(row.key, None)

    def fit(self, room: int) -> None:
        """Without the rows taken last, as far as what is shown passes ``room``."""
        while self.order and (over := self.length() - room) > 0:
            while self.order and over > 0:
                row = self.order.pop()
                self._drop(row)
                over -= len(row.text)

    def length(self) -> int:
        for key, rows in self.rows.items():
            if key not in self.sizes:
                framed = self.frame if key[0] == "answer" else 0
                framed += len(DECIDING_LEFT) if self.pool.deciding[key] else 0
                self.sizes[key] = len(self.written(key, rows)) + 1 + framed
        return sum(size for key, size in self.sizes.items() if key in self.rows)

    def written(self, key: tuple[str, int], rows: Mapping[int, _Row]) -> str:
        """The rows shown of a unit, in their order, what is left out between two of them said."""
        named = {
            place: self.named(text, self.whole[text.same] > 0)
            for place, text in self.texts.get(key, {}).items()
            if place not in rows and (key, place) in self.says
        }
        return _joined(
            rows, self.pool.count[key], named, self.pool.marks[key], on_one_line=key[0] != "answer"
        )


def _joined(
    rows: Mapping[int, _Row],
    of: int,
    named: Mapping[int, str] | None = None,
    mark: str = "",
    *,
    on_one_line: bool = False,
) -> str:
    """The rows shown, in their order, the mark where text is left out between two of them.

    ``named`` are the lines that stand in place of a running text left out, by its place. After
    a gap the ``mark`` of the detonation the unit was recorded in is said again, and what the
    list the next row stands in is a list of, where the row before was of another.
    ``on_one_line`` a value cut by the mark is closed before it and opened again after it: what
    stands between two quotes stays a quoted value.
    """
    said: list[str] = []
    last, head = -1, ""
    named = named or {}
    between = " " if on_one_line else "\n"

    def _gap(start: int, end: int) -> None:
        """What stands for the rows from ``start`` up to ``end``."""
        if on_one_line and last >= 0 and rows[last].ends_quoted:
            said.append('"')
        at = start
        for place in sorted(place for place in named if start <= place < end):
            if place > at:
                said.append(LEFT_OUT + between)
            said.append(named[place] + between)
            at = place + 1
        if at < end:
            said.append(LEFT_OUT + between)

    for place in sorted(rows):
        row = rows[place]
        if place != last + 1:
            _gap(last + 1, place)
            before = rows[last].text if last >= 0 else ""
            of_list = "" if row.head == head or row.head in before else row.head
            detonation = _DETONATION_RE.search(row.head)
            of_mark = "d" + next(filter(None, detonation.groups())) if detonation else mark
            if of_mark and not _DETONATION_RE.match(row.text.lstrip(' "')):
                said.append(f"({of_mark}{f', {of_list}' if of_list else ''}) ")
            elif of_list:
                said.append(f"({of_list}) ")
            if on_one_line and row.begins_quoted:
                said.append('"')
        head = row.head
        if on_one_line:
            text = row.text.replace("\n", " ")
            said.append(text.lstrip() if said and said[-1].endswith(" ") else text)
        else:
            said.append(row.text if row.text.endswith("\n") else row.text + "\n")
        last = place
    if last != of - 1:
        _gap(last + 1, of)
    return "".join(said).rstrip()


def _filled(pack: str) -> list[str]:
    return [line for line in pack.split("\n") if line.strip()]


def _as_held(rows: Mapping[int, _Row], mark: str) -> str:
    """The rows of a pack's line as its entry says them, and no word of the selection's: neither
    the name of a text left out nor a detonation or a quote. The head of its list, which are the
    entry's words, is a part of its own. A character no reader writes parts two rows that do not
    follow each other, so nothing stands across them."""
    said, last = [], -1
    for place in sorted(rows):
        text = rows[place].text.replace("\n", " ")
        if mark and not place:
            text = text.replace(f"] ({mark}) ", "] ", 1)
        head = f"\0{rows[place].head}" if rows[place].head else ""
        said.append(text if place == last + 1 else f"{head}\0{text}")
        last = place
    return "".join(said).strip()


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
    claims, answers = material.claims, material.marked_answers
    pack = _filled(material.marked_pack)
    long_facts = set(material.long_facts)
    stated = values(material.standing)
    for at, fact in enumerate(material.facts):
        if at not in long_facts:
            stated |= values(fact)
    elsewhere = sum(len(row.line) + 1 for row in material.elsewhere) if listing else 0
    kept_elsewhere = min(elsewhere, int(room * ELSEWHERE_SHARE))
    rest = (
        len(material.marked_pack)
        + sum(len(material.facts[at]) + 1 for at in long_facts)
        + sum(len(a.head) + len(a.body) + len(a.tail) + frame + 3 for a in answers)
    )
    claims_room = max(int(room * CLAIMS_SHARE), room - rest - kept_elsewhere)
    need = sum(len(claim.whole) + 1 for claim in claims)
    if need <= claims_room:
        lines = _whole(material, out)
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
        out.pack, out.pack_held = material.marked_pack, material.pack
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
    claims, answers = material.claims, material.marked_answers
    in_whole = {
        value
        for claim in claims
        if claim.label in out.whole_claims
        for value in values(claim.whole)
    }
    claimed: set[str] = set()
    cited: Counter[str] = Counter()
    asked = [Claim("", material.asked, material.asked)] if material.asked else []
    for claim in (*claims, *asked):
        told = _told(claim.whole)
        claimed |= told
        cited.update({value for value in told if value.startswith(("ev_", "0x"))})
    # What the claims name, a function by its address or its name among it.
    spoken_of = frozenset(claimed)
    claimed |= stated
    shown = set(stated)
    for line in (*out.claims, *out.openings):
        shown |= _told(line)
    quoted = _Quoted([*claims, *asked])
    # Which of the section's claims state what, for the running texts they speak of.
    stating: dict[str, list[int]] = defaultdict(list)
    for number, claim in enumerate((*claims, *asked)):
        for value in _told(claim.whole) | {
            f"p:{_letters(a or b)[0]}" for a, b in _QUOTED_RE.findall(claim.words)
        }:
            if len(stating[value]) < CLAIMS_COUNTED:
                stating[value].append(number)

    def _spoken(told: Collection[str]) -> int:
        """How many claims quote a text that tells ``told``, or state several values of it."""
        by: Counter[int] = Counter()
        for value in told:
            for number in stating.get(value, ()):
                by[number] += VALUES_OF_A_TEXT if value.startswith("p:") else 1
        return sum(count >= VALUES_OF_A_TEXT for count in by.values())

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
        if answer.tail and len(answer.tail) <= SHORT_TAIL_CHARS:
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
    pool = _Pool(left, quoted, _weight, _spoken, spoken_of)
    of_entry: list[str] = []
    entry = ""
    for line in pack:
        if found := ENTRY_ID_RE.search(line[:24]):
            entry = found.group(0)
        of_entry.append(entry)
    for at, line in enumerate(pack):
        if at in standing:
            pool.stands(line)
        else:
            pool.add("pack", at, line, material.detonations.get(of_entry[at], ""))
    for at in headed:
        if at in whole:
            pool.stands(answers[at].body)
        else:
            pool.add("answer", at, answers[at].body, _origin(material, answers[at].head), named[at])
    for at in sorted(long_facts):
        pool.add("fact", at, material.facts[at])
        left -= 120

    def _entry(text: _TextLeft) -> str:
        kind, at = text.unit
        found = ENTRY_ID_RE.search(answers[at].head) if kind == "answer" else None
        return of_entry[at] if kind == "pack" else found.group(0) if found else ""

    def _named(text: _TextLeft, elsewhere: bool) -> str:
        return text.named(_entry(text), material.reads, elsewhere)

    # The running texts the section's claims speak of go in first and whole, the one most of
    # them speak of before the others.
    mine: dict[int, _TextLeft] = {}
    spoken = [
        text for text in pool.texts if text.claims >= min(OWN_CLAIMS, len(claims) + len(asked)) > 0
    ]
    for text in sorted(spoken, key=lambda text: (-text.claims, text.size)):
        mine.setdefault(text.same, text)
    budget = max(left * OWN_TEXTS_SHARE, min(OWN_TEXTS_CHARS, left * OWN_TEXTS_MOST))
    own: list[_Row] = []
    for text in mine.values():
        if text.row is not None and text.size + 40 <= budget:
            budget -= text.size + 40
            own.append(text.row)
    given = pool.taken(left, shown, own, _named, frame)
    taken = given.rows
    used = given.length()
    out.own_left = [
        OwnText(text.said, _entry(text), text.text)
        for text in mine.values()
        if not given.whole[text.same]
    ]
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
        if at in whole or (len(rows) == of and blanks + used <= left):
            out.answers.append(None)
            used += 0 if at in whole else max(0, blanks)
        elif rows:
            some = f"({len(rows):,} of {of:,} rows)" if len(rows) < of else ""
            decide = pool.deciding["answer", at] - sum(row.decides for row in rows.values())
            if decide:
                some = f"{some[:-1]}, {DECIDING_LEFT.format(count=decide)})"
            out.answers.append((given.written(("answer", at), rows), some))
        else:
            out.answers.append(("", f"(not shown, {len(answers[at].body):,} characters)"))
    lines, held, left_out = [], [], []
    bare = _filled(material.pack)
    for at, line in enumerate(pack):
        rows = taken.get(("pack", at), {})
        if at in standing or len(rows) == pool.count["pack", at]:
            lines.append(line)
            held.append(bare[at])
        elif rows:
            lines.append(given.written(("pack", at), rows))
            held.append(_as_held(rows, material.detonations.get(of_entry[at], "")))
        else:
            left_out.append(at)
    if left_out:
        lines.append(_pack_lines_left(pack, left_out, 20 if left > 0 else 0))
    out.pack, out.pack_held = "\n".join(lines), "\n".join(held)
    for at in sorted(long_facts):
        rows, of = taken.get(("fact", at), {}), pool.count["fact", at]
        name = material.facts[at][:80].partition(":")[0]
        if len(rows) == of:
            continue
        said = given.written(("fact", at), rows) if rows else ""
        if 0 not in rows:
            said = f"{name}: {said}"
        out.facts[at] = f"{said} ({len(rows):,} of {of:,} rows)"
    return max(0, left - used)


def _origin(material: Material, head: str) -> str:
    """The detonation the entry an answer's heading names was recorded in."""
    found = ENTRY_ID_RE.search(head)
    return material.detonations.get(found.group(0), "") if found else ""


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
        first = False
        places.append(behind if row.claim is not None else None)
        if row.claim is not None:
            first = not denials.sides[behind][1].isdisjoint(said)
            behind += 1
        lines.append(row.line)
        texts.append(opening(row.claim.words, ELSEWHERE_CHARS) if row.claim else "")
        denies.append(first)
    shown = set()
    for line in (*out.claims, *out.openings, out.pack):
        shown |= values(line)
    for answer, given in zip(material.answers, out.answers, strict=False):
        shown |= values(answer.body if given is None else given[0])
    # A denial of what the section's own claims state goes in whole, or else by its opening.
    whole = [row.claim.whole if denies[at] and row.claim else "" for at, row in enumerate(others)]
    adds = [
        len(values(full or line) - shown) / (80 + len(full or line))
        for full, line in zip(whole, lines, strict=True)
    ]
    kept = set()
    # Those first, then what adds most.
    for at in sorted(range(len(others)), key=lambda at: (not denies[at], -adds[at], at)):
        place = places[at]
        for line, text in ((whole[at], None), (lines[at], texts[at])):
            if not line or len(line) + 1 > left:
                continue
            if place is not None:
                line += denials.mark(place, text, out.denied)
            if len(line) + 1 <= left:
                left -= len(line) + 1
                lines[at] = line
                if place is not None:
                    out.denied |= denials.shown(place, text)[1]
                kept.add(at)
                break
    out.elsewhere = [lines[at] for at in sorted(kept)]
    if missing := [row for at, row in enumerate(others) if at not in kept]:
        are = "claim of the run is" if len(missing) == 1 else "claims of the run are"
        marked = sum(bool(row.claim and row.claim.mark) for row in missing)
        of_them = "" if len(missing) == 1 else f"{marked:,} of them "
        named = f", {of_them}named by an objection" if marked else ""
        out.unlisted = f"- {len(missing):,} more {are} not listed here{named}"
