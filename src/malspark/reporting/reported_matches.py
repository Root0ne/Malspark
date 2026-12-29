"""Whether a sentence says what the program does, or only that a rule matched.

"The scanner reports 'open remote shell' at 0x4760" repeats a tool's answer. A
report rests on a rule where its writer says something of the program in words
of its own; a repeated match is the match again. The reading is by who says
what: a clause that opens with the match or the tool and goes on with what a
tool does to a match (reports, labels, tags) is the tool's, and so is a list of
rule names and places that follows it. Every other clause is the writer's, and
where it may rest on the match the match is no mere repeat.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable
from dataclasses import dataclass, replace

from malspark.analysis.sandbox_sections import is_item_id
from malspark.analysis.technique_ids import TECHNIQUE_WORD_RE
from malspark.schemas.evidence import ENTRY_ID_RE

# Where one clause ends and the next begins; a named group is an "and" between them.
_CLAUSE_RE = re.compile(
    r":\s+|;\s+(?:(?P<semi>and)\s+)?|"
    r",\s+(?:(?P<comma>and)\s+)?|"
    r"(?<!\s)\s++(?=(?:which|so|because|since|therefore|thus|hence|where|while|when)\b)|"
    r"(?<!\s)\s++(?P<bare>and)\s++"
    r"(?=(?:the\s+)?[\w'-]+\s+(?:\w+\s+)?(?:match|report|label|flag|tag|list)(?:e?s|ed)\b)",
    re.IGNORECASE,
)
# A clause that speaks of the one before it, whatever joins the two.
_LEANS_RE = re.compile(
    r"(?:so|thus|therefore|hence|which|because|since|as|where|while|when|"
    r"this|that|these|those|it|they|both)\b",
    re.IGNORECASE,
)
_CONCLUDES_RE = re.compile(
    r"(?:and\s+)?(?:so|thus|therefore|hence|this|that|these|those|which|together)\b", re.IGNORECASE
)
# What a tool is said to have written, in marks.
_MARKED_RE = re.compile(r"(?<!\w)'[^']*'(?!\w)|\"[^\"]*\"|`[^`]*`|‘[^’]*’|“[^”]*”")
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9]*")
_BRACKETED_RE = re.compile(r"\[([^\[\]]*)\]")
_PLACE_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_OF_A_MATCH_RE = re.compile(r"(?:rule|match|hit|label|tag|flag)(?:e?s|led|ged)?", re.IGNORECASE)
_REPORTS_RE = re.compile(
    r"(?:report|label|list|flag|tag|name|match|record|raise|assert|carr|mark|map|cover|"
    r"assign)(?:s|es|ed|led|ged|ped|y|ies|ied)?",
    re.IGNORECASE,
)
# What joins the words of a report and says nothing by itself.
_JOINING = frozenset(
    "a an the this that these those its both all several some other also one two three four "
    "five and or at in on of to for from by with under as behind it them is are was were be been "
    "has have including offset offsets address addresses place places routine routines function "
    "functions sample file binary entry entries item items row rows capability capabilities many "
    "further about example set style only once twice six seven eight nine ten twenty hits".split()
)


def _words(text: str) -> list[str]:
    return [found.group(0).lower() for found in _WORD_RE.finditer(text)]


def _without_citations(sentence: str) -> str:
    """``sentence`` without the brackets that hold ids alone."""

    def _cut(found: re.Match[str]) -> str:
        held = [part for part in re.split(r"[\s,;]+", found.group(1)) if part]
        ids = all(
            ENTRY_ID_RE.fullmatch(p) or TECHNIQUE_WORD_RE.fullmatch(p) or is_item_id(p)
            for p in held
        )
        return " " if ids else found.group(0)

    return _BRACKETED_RE.sub(_cut, sentence)


def _alike(one: str, other: str) -> bool:
    """Whether two words are one in another form: "create" and "creation", "key" and "keys"."""
    short, long = sorted((one, other), key=len)
    if long in (short, f"{short}s", f"{short}es"):
        return True
    size = max(4, len(short) - 2)
    return len(short) >= 4 and one[:size] == other[:size]


def _opens_with_a_match(words: list[str], engines: Collection[str]) -> bool:
    """Whether a clause opens with the tool or the match and then says it was reported."""
    for at, word in enumerate(words):
        if word in engines or _OF_A_MATCH_RE.fullmatch(word):
            return any(_REPORTS_RE.fullmatch(later) for later in words[at:])
        if word not in _JOINING:
            return False
    return False


def _shortened(rules: Iterable[str]) -> set[str]:
    """Each rule's name, and it without its last words where three words are left."""
    out: set[str] = set()
    for name in rules:
        words = name.split()
        out.update(" ".join(words[:size]) for size in range(min(3, len(words)), len(words) + 1))
    return out - {""}


def _clauses(sentence: str) -> list[tuple[bool, str]]:
    """The clauses of ``sentence``, each with whether a bare "and" sets it beside the one before."""
    out: list[tuple[bool, str]] = []
    at, beside = 0, True
    for found in _CLAUSE_RE.finditer(sentence):
        out.append((beside, sentence[at : found.start()]))
        at, beside = found.end(), found.lastgroup is not None
    out.append((beside, sentence[at:]))
    return [(beside, clause) for beside, clause in out if clause.strip()]


@dataclass(frozen=True)
class _Read:
    """The rules a sentence reports and those it states, and the words of its writer's own clauses.

    ``joined`` says that one of those clauses may rest on a report beside it.
    """

    reported: set[str]
    stated: set[str]
    own: set[str]
    joined: bool


def _read(
    sentence: str,
    names: Collection[str],
    tools: Collection[str],
    rules: re.Pattern[str],
    lists: bool,
) -> _Read:
    """What each clause of ``sentence`` is; ``lists`` says that a bare list of rules reports."""
    from malspark.memory.attck_loader import technique_entry
    from malspark.reporting.rule_matches_said import names_in

    entries = (technique_entry(tid) for tid in set(TECHNIQUE_WORD_RE.findall(sentence)))
    known = {word for entry in entries if entry is not None for word in _words(entry.name)}

    def _says_nothing(word: str) -> bool:
        return (
            word in _JOINING
            or word in tools
            or word in known
            or bool(_OF_A_MATCH_RE.fullmatch(word) or _REPORTS_RE.fullmatch(word))
        )

    read = _Read(set(), set(), set(), False)
    joined = False
    reports = lists
    headed = True
    for at, (beside, clause) in enumerate(_clauses(_without_citations(sentence))):
        bare = TECHNIQUE_WORD_RE.sub(" ", _PLACE_RE.sub(" ", clause))
        others = _words(_MARKED_RE.sub(" ", rules.sub(" ", bare)))
        reported_before = reports
        named = names_in(clause, names)
        if not all(_says_nothing(word) for word in others):
            reports = False
        elif _opens_with_a_match(others, tools):
            reports = True
        elif not (at or named):
            # A technique's name heads the sentence and says nothing by itself.
            continue
        if reports:
            read.reported.update(named)
        else:
            read.stated.update(named)
            read.own.update(_words(bare))
        # "and" sets two statements side by side; any other joint may rest one on the other.
        if reports != reported_before and not headed:
            joined = joined or not beside or _LEANS_RE.match(clause) is not None
        headed = False
    return replace(read, joined=joined)


def only_reported(
    sentence: str,
    names: Iterable[str],
    engines: Iterable[str],
    *,
    a_list_reports: bool = True,
    rules: Iterable[str] = (),
    before: str = "",
) -> set[str]:
    """The rule ``names`` of ``sentence`` it certainly says no more of than that they matched.

    ``names`` are those it writes; ``engines`` what the run calls the tools the
    rules came from; ``rules`` every rule that matched, of whose names a sentence
    may leave out the end. A clause reports where it opens with the tool or the
    match and holds no word but whole rule names, technique names, places, what it
    quotes and what a tool does to a match. A clause with no word but those goes
    with the clause before it; one that opens the sentence is a list of matches
    (``a_list_reports``), or, in a finding's own title, what the finding states.
    Every other clause is the writer's own. A rule it names is stated, and so is
    one of a report it is joined to by anything but "and", or that it shares a
    word with: the writer may rest on that match. ``before``, the sentence that
    stands before this one, is read for such a word too.
    """
    wanted = list(names)
    if not wanted:
        return set()
    every = {*wanted, *_shortened(rules)}
    whole = re.compile(
        r"(?<!\w)(?:" + "|".join(map(re.escape, sorted(every, key=len, reverse=True))) + r")(?!\w)",
        re.IGNORECASE,
    )
    tools = {word for engine in engines for word in _words(str(engine))}
    read = _read(sentence, wanted, tools, whole, a_list_reports)
    if read.joined:
        return set()
    own = read.own | _read(before, (), tools, whole, True).own
    return {
        name
        for name in read.reported - read.stated
        if not any(_alike(word, said) for word in _sought(name) for said in own)
    }


def concludes(sentence: str) -> bool:
    """Whether ``sentence`` begins as one that rests on the sentence before it."""
    return _CONCLUDES_RE.match(sentence) is not None


def _sought(name: str) -> list[str]:
    """The words of a rule's name that say what it looks for."""
    return [word for word in _words(name) if word not in _JOINING]
