"""Whether a sentence says what the program does, or only that a rule matched.

"The scanner reports 'open remote shell' at 0x4760" repeats a tool's answer. A
report rests on a rule where its writer says something of the program in words
of its own; a repeated match is the match again. The reading is by who says
what: a clause that opens with the match or the tool and goes on with what a
tool does to a match (reports, labels, tags) is the tool's, and so is a list of
rule names and places that follows it. Every other clause is the writer's.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable

from malspark.analysis.technique_ids import TECHNIQUE_WORD_RE

_CLAUSE_RE = re.compile(
    r"[;:]\s+|,\s+(?=(?:and\s+)?(?:which|so|because|since|as)\b)|,\s+(?:and\s+)?|"
    r"(?<!\s)\s++and\s++(?=(?:the\s+)?[\w'-]+\s+(?:\w+\s+)?(?:match|report|label|flag|tag|list)(?:e?s|ed)\b)",
    re.IGNORECASE,
)
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9]*")
_BRACKETED_RE = re.compile(r"\[[^\[\]]*\]|\([^()]*\)")
_PLACE_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_OF_A_MATCH_RE = re.compile(r"(?:rule|match|hit|label|tag|flag)(?:e?s|led|ged)?", re.IGNORECASE)
_REPORTS_RE = re.compile(
    r"(?:report|label|list|flag|tag|name|match|record|raise|assert|carr|mark|map|cover|"
    r"assign)(?:s|es|ed|led|ged|ped|y|ies|ied)?",
    re.IGNORECASE,
)
# What joins the words of a report and says nothing by itself.
_JOINING = frozenset(
    "a an the this that these those its both all several some other also only one two three four "
    "five and or at in on of to for from by with under as behind it them is are was were be been "
    "has have including offset offsets address addresses place places routine routines function "
    "functions sample file entry entries item items row rows capability capabilities".split()
)


def _words(text: str) -> list[str]:
    return [found.group(0).lower() for found in _WORD_RE.finditer(text)]


def _alike(one: str, other: str) -> bool:
    """Whether two words are one in another form: "create" and "creation"."""
    size = max(4, min(len(one), len(other)) - 2)
    return one == other or (min(len(one), len(other)) >= 4 and one[:size] == other[:size])


def _is_a_report(words: list[str], engines: Collection[str]) -> bool:
    """Whether a clause opens with the tool or the match and then says it was reported."""
    for at, word in enumerate(words):
        if word in engines or _OF_A_MATCH_RE.fullmatch(word):
            return any(_REPORTS_RE.fullmatch(later) for later in words[at:])
        if word not in _JOINING:
            return False
    return False


def only_reported(
    sentence: str, names: Iterable[str], engines: Iterable[str], *, a_list_reports: bool = True
) -> set[str]:
    """The rule ``names`` of ``sentence`` it only reports a match of.

    ``names`` are those it writes; ``engines`` what the run calls the tools the
    rules came from. A clause with no word but rule names, technique names and
    places goes with the clause before it; one that opens the sentence is a
    list of matches (``a_list_reports``), or, in a finding's own title, what the
    finding states. A rule is stated where a clause of the writer's own names
    it, or says in two of its words (its one word) what it looks for.
    """
    from malspark.memory.attck_loader import technique_entry
    from malspark.reporting.rule_matches_said import names_in

    wanted = list(names)
    if not wanted:
        return set()
    tools = {word for engine in engines for word in _words(str(engine))}
    entries = (technique_entry(tid) for tid in set(TECHNIQUE_WORD_RE.findall(sentence)))
    known = {word for entry in entries if entry is not None for word in _words(entry.name)}
    sought = {
        name: [w for w in _words(name) if w not in _JOINING and len(w) > 2] for name in wanted
    }
    known.update(word for name in wanted for word in _words(name))
    out: set[str] = set()
    own: list[str] = []
    stated: set[str] = set()
    reports = a_list_reports
    for clause in _CLAUSE_RE.split(sentence):
        named = names_in(clause, wanted)
        bare = TECHNIQUE_WORD_RE.sub(" ", _PLACE_RE.sub(" ", _BRACKETED_RE.sub(" ", clause)))
        words = _words(bare)
        if _is_a_report(words, tools):
            reports = True
        elif any(
            word not in _JOINING
            and word not in tools
            and word not in known
            and not _REPORTS_RE.fullmatch(word)
            for word in words
        ):
            reports = False
        if reports:
            out |= named
        else:
            stated |= named
            own += words
    said = set(own)
    for name in out - stated:
        held = sum(any(_alike(word, other) for other in said) for word in sought[name])
        if held >= min(2, max(1, len(sought[name]))):
            stated.add(name)
    return out - stated
