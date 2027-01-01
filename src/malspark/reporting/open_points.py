"""What the analysis left open leaves the report's prose and is listed in the evidence bundle.

"Their content was not read" and "the set is not established" say how far the analysis went.
They are no finding on the file, and the report has a section of its own for its limits. Once
every check and rewrite is done, :func:`move_open_points` takes such a sentence out of the other
sections, or the clause at its end that says so ("it writes the file, but the callers were not
read"), and keeps each on the report for the bundle's list.

What a clause says is told by ``absence_answers.leaves_unsettled``: what the file lacks, what a
run did not show and whose a thing is stay, and in doubt a sentence stays. It stays as well
where its text would be empty without it, or where the sentence after it points back to it. One
pass over each text; no model is asked.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Sequence
from dataclasses import dataclass

from malspark.reporting.absence_answers import leaves_unsettled
from malspark.reporting.models import MalwareReport, OpenPoint
from malspark.reporting.sentence_ends import FACT_AFTER
from malspark.reporting.statement_nature import only_names_its_topic
from malspark.reporting.statements import (
    SECTION,
    Place,
    Statement,
    _only_ids,
    cited_in,
    places_of,
    statements_in,
)
from malspark.utils.sentence_cut import left_out_span

LISTED_TITLE = "What the analysis left open"

# The records whose text the pass reads beside the sections, by what their ids begin with.
_PROSE = (
    "key_findings.",
    "capability_summary.",
    "execution_flow.",
    "procedures.",
    "encryption_scheme",
    "communications.",
)
# The one section that is about what the analysis left open.
_LIMITS = "limitations"

# A text set apart, whose words are not the sentence's own.
_APART = re.compile(
    r"`[^`\n]{1,400}`|\"[^\"\n]{1,400}\"|“[^“”\n]{1,400}”|(?<!\w)'[^'\n]{1,400}'(?!\w)"
    r"|\([^()\n]{1,400}\)|\[[^\[\]\n]{1,400}\]"
)
# Where a clause of its own begins. After "and" and before "whose" one begins only where a
# statement stands before it (:data:`_VERB`): else the word joins two things of one clause ("A
# and B were not read"). What "which" and "whose" say ends at the next comma.
_JOINT = re.compile(
    r";\s+(?:(?:and|but|so)\s+)?|,?\s{1,4}(?P<word>but|so|although|though|while|whereas|because"
    r"|since)\s+|,?\s{1,4}(?P<and>and)\s+|(?P<of>,\s+which|,?\s{1,4}whose)\s+|\s[—–]\s+"
    r"|(?P<colon>:)\s+",
    re.IGNORECASE,
)
_NOT_DONE = re.compile(
    r"(?:is|are|was|were|has|have|does|do|did|could|can)\s*not\b|remains?\b", re.IGNORECASE
)
# A verb of a statement: an auxiliary, one with its object behind it, or the one of a pronoun the
# clause begins with.
_VERB = re.compile(
    r"\b(?:is|are|was|were|has|have|had|does|do|did|can|cannot|could|may|might|will|would|remains?)\b"
    r"|\b[a-z]{2,}(?:s|ed)\s+(?:the|an?|its|their|this|that|these|no|all|each|every|any|both|one|two"
    r"|three)\b"
)
_ITS_PRONOUN = re.compile(r"\W*(?:it|they|we)\s", re.IGNORECASE)
# What may be such a verb, or a noun ("calls FUN_1", "routines at 0x10"). Where one stands before
# a joint word and no verb is told, the sentence may state something, and stays.
_MAY_STATE = re.compile(
    r"\b(?!(?:its|this|thus|was|has|does)\b)[a-z]{2,}(?:s|ude)\s+(?!(?:and|or|of)\b)(?=[^\s_])"
)
_JOINS = re.compile(r"\s(?:and|whose|which)\s", re.IGNORECASE)
# "We assess that A is B and that C is not settled", "it ends in a jump that was not resolved":
# the clause states something before its "that".
_STATES_THAT = re.compile(r"^\W*(?:it|they|we)\b.*\sthat\s", re.IGNORECASE)
# What follows from an open point without a word of the analysis: "so no deletion is shown".
_NOTHING_SHOWN = re.compile(
    r"\b(?:no|not)\s[^,;]{0,160}?\b(?:shown|stated|described|established|attributed?)\b",
    re.IGNORECASE,
)
# What makes the words after it no sentence of their own.
_SUBORDINATE = re.compile(
    r"^\W*(?:although|though|while|whereas|because|since|if|when|where|whether|how|what|which)\b",
    re.IGNORECASE,
)
_QUESTION = re.compile(r"\W*(?:whether|how|what|which|who|where|when|why)\b", re.IGNORECASE)
# The bracket a text ends with.
_LAST_BRACKET = re.compile(r"[\[(]([^\[\]()\n]*)[\])]\Z")
_BRACKET_WITHIN = 400
# What begins by pointing back at the sentence before it, and what points at all it said and so
# at the clause at its end too ("We assess this as ...", "None of these ...").
_ALL_SAID = (
    r"(?:(?:we\s+[a-z]+|(?:none|all|each|most|some|any|one|both|neither)\s+of)\s+)?"
    r"(?:this|these|those|them)|that|such|both|neither|therefore|thus|hence|so|otherwise"
)
_POINTS_AT_ALL = re.compile(rf"\W*(?:{_ALL_SAID})\b", re.IGNORECASE)
_POINTS_BACK = re.compile(
    rf"\W*(?:{_ALL_SAID}|it|its|they|their|either|however|but|instead|nor|the\s+same)\b",
    re.IGNORECASE,
)
_NO_SENTENCE = re.compile(r"[ \t]*(?:>|\||#{1,6}[ \t]|```|~~~)")
_MARKER = re.compile(r"[ \t]*(?:[-*+•]|\d{1,3}[.)])[ \t]+")


@dataclass(frozen=True)
class _Part:
    """One clause of a sentence: where it stands, and the word that joins it to the one before."""

    begin: int
    end: int
    word: str


def _plain(text: str) -> str:
    """``text`` with what is set apart in it blanked, every place kept."""
    return _APART.sub(lambda found: "_" * len(found.group()), text)


def _parts(plain: str) -> list[_Part]:
    """The clauses of a sentence, in order."""
    out: list[_Part] = []
    begin, word = 0, ""
    verbs = [found.start() for found in _VERB.finditer(plain)]

    def _states(end: int) -> bool:
        """Whether the clause begun last states something before ``end``."""
        at = bisect_left(verbs, begin)
        return bool(_ITS_PRONOUN.match(plain, begin)) or (at < len(verbs) and verbs[at] < end)

    for found in _JOINT.finditer(plain):
        if found["and"] and not (_NOT_DONE.match(plain, found.end()) or _states(found.start())):
            continue
        if found["of"]:
            following = _JOINT.search(plain, found.end())
            if "," in plain[found.end() : following.start() if following else len(plain)]:
                continue
            if found["of"][0] != "," and not (_states(found.start()) or word == "and"):
                continue
        out.append(_Part(begin, found.start(), word))
        begin = found.end()
        word = next((said.lower() for said in found.groups() if said), "")
    out.append(_Part(begin, len(plain), word))
    return out


def _may_state(clause: str) -> bool:
    """Whether an open ``clause`` may state something beside what is open."""
    if _STATES_THAT.match(clause):
        return True
    joins = [found.start() for found in _JOINS.finditer(clause)]
    return bool(joins) and _MAY_STATE.search(clause, 0, joins[-1]) is not None


# How many words before a colon are a label of what follows ("Provenance: ...").
_LABEL_WORDS = 2


def _sound_end(plain: str) -> int | None:
    """Where the part of a sentence ends that says something beside what is open: its length
    where nothing is taken from its end, 0 where nothing sound is left, ``None`` where that
    cannot be told."""
    parts = _parts(plain)
    clauses = [plain[one.begin : one.end] for one in parts]
    is_open = [leaves_unsettled(clause) for clause in clauses]
    if not any(is_open):
        return len(plain)
    for at in range(1, len(parts)):
        # What follows from an open point, and the reason for one, go with it.
        if is_open[at - 1] and (
            parts[at].word in ("because", "since")
            or (parts[at].word in ("so", "and") and _NOTHING_SHOWN.search(clauses[at]))
        ):
            is_open[at] = True
    left = len(parts)
    while left and is_open[left - 1]:
        left -= 1
        if _may_state(clauses[left]):
            return None
    if not left:
        return 0
    if left == len(parts):
        return len(plain)
    sound = plain[: parts[left - 1].end]
    if left == 1 and (
        (parts[1].word == ":" and len(sound.split()) <= _LABEL_WORDS)
        # "How it came and where it was first seen is not recorded": one open point.
        or (_QUESTION.match(sound) and _QUESTION.match(clauses[1]))
    ):
        return 0
    if parts[left].word == ":" or (_SUBORDINATE.match(sound) and "," not in sound):
        return None
    return len(sound)


@dataclass(frozen=True)
class _Cut:
    """What leaves one statement: the text that goes and the one that stays, "" for none."""

    gone: str
    left: str


def _closing(said: str) -> int:
    """Where the end of the sentence ``said`` begins: its mark and the ids it cites there."""
    at = len(said)
    while True:
        while at and said[at - 1] in " \t.!?":
            at -= 1
        found = _LAST_BRACKET.search(said, max(at - _BRACKET_WITHIN, 0), at)
        if found is None or not _only_ids(found.group(1)):
            return at
        at = found.start()


def _cut_of(said: str) -> _Cut | None:
    """What of the sentence ``said`` is listed in the bundle instead, ``None`` for nothing."""
    if _NO_SENTENCE.match(said) or FACT_AFTER in said or said.rstrip().endswith(":"):
        return None
    marker = _MARKER.match(said)
    first = marker.end() if marker else 0
    stop = _closing(said)
    end = _sound_end(_plain(said[first:stop]))
    if end is None or end == stop - first:
        return None
    if not end:
        return _Cut(said[first:], "")
    sound, closing = said[:first] + said[first : first + end].rstrip(" ,;:—–"), said[stop:]
    if cited_in(sound):
        # The citations at the sentence's end are the clause's.
        gone = said[first + end :]
        closing = next((mark for mark in closing if mark in ".!?"), "")
    else:
        gone = said[first + end : stop]
    return _Cut(gone.strip(" ,;—–"), sound + closing)


def _cuts(text: str, statements: Sequence[Statement]) -> dict[int, _Cut]:
    """What leaves each statement of one text, by its place among them."""
    found = {n: cut for n, one in enumerate(statements) if (cut := _cut_of(one.text)) is not None}
    # From the last on: whether the sentence after one stays is known by then.
    following: Statement | None = None
    for n in range(len(statements) - 1, -1, -1):
        one, cut = statements[n], found.get(n)
        if (
            cut is not None
            and following is not None
            and "\n" not in text[one.end : following.start]
            and (_POINTS_AT_ALL if cut.left else _POINTS_BACK).match(following.text)
        ):
            del found[n]
            cut = None
        if cut is None or cut.left:
            following = one
    _keep_under_a_topic(text, statements, found)
    if all(n in found and not found[n].left for n, one in enumerate(statements) if one.states):
        return {}
    return found


def _keep_under_a_topic(text: str, statements: Sequence[Statement], found: dict[int, _Cut]) -> None:
    """Take back what would leave a heading or a topic with nothing under it, or a list shorter
    than the line that opens it says ("Two were seen:")."""
    line: list[int] = []
    bare = listing = False
    for n, one in enumerate(statements):
        line.append(n)
        if n + 1 < len(statements) and "\n" not in text[one.end : statements[n + 1].start]:
            continue
        gone = [m for m in line if m in found and not found[m].left]
        stays = [statements[m] for m in line if m not in gone]
        listing = listing and _MARKER.match(statements[line[0]].text) is not None
        says = any(at.states and not only_names_its_topic(at.text) for at in stays)
        if gone and not says and (stays or bare or listing):
            for m in gone:
                del found[m]
            says = True
        bare = not says and (bool(stays) or bare)
        listing = listing or statements[line[-1]].text.rstrip(" *_").endswith(":")
        line = []


def _without(text: str, statements: Sequence[Statement], cuts: dict[int, _Cut]) -> str:
    """``text`` with every cut made, every other character kept. A line with nothing left goes
    with its break, and with the empty line after it where it was a paragraph of its own."""
    lines = [0, *(found.end() for found in re.finditer("\n", text))]
    line_of = [bisect_right(lines, one.start) - 1 for one in statements]
    stays_on = {line_of[n] for n in range(len(statements)) if n not in cuts or cuts[n].left}
    pieces: list[str] = []
    at = 0
    for n, one in enumerate(statements):
        if (cut := cuts.get(n)) is None:
            continue
        if cut.left:
            pieces += (text[at : one.start], cut.left)
            at = one.end
            continue
        start, end = left_out_span(text, one.start, one.end)
        if line_of[n] not in stays_on:
            start = lines[line_of[n]]
            end += text.startswith("\n", end)
            if text[max(start - 2, 0) : start] in ("", "\n\n"):
                end += text.startswith("\n", end)
        pieces.append(text[at : max(at, start)])
        at = max(at, end)
    pieces.append(text[at:])
    return "".join(pieces).rstrip()


def _read_here(place: Place) -> bool:
    """Whether the pass reads ``place``: prose of the report model that can be written anew. Not
    the limitations; not an answer to the analyst, which may be just that a thing is open; not
    advice, whose reason it may be; not a cell, which is a value."""
    if place.write is None or place.whole or place.id.startswith(_LIMITS):
        return False
    return place.kind == SECTION or place.id.startswith(_PROSE)


def move_open_points(report: MalwareReport, *, narrative_written: bool = True) -> None:
    """Take what the analysis left open out of the prose of ``report`` and list it there
    (``MalwareReport.open_points``), each once. ``narrative_written`` as ``places_of`` takes it:
    the platform's own fallback summary is not read."""
    listed: dict[tuple[str, str], OpenPoint] = {}
    changed: dict[str, str] = {}
    standing: set[str] = set()
    for place in places_of(report, narrative_written=narrative_written):
        statements = statements_in(place)
        cuts = _cuts(place.text, statements) if _read_here(place) else {}
        standing.update(one.text for n, one in enumerate(statements) if n not in cuts)
        if not cuts or place.write is None:
            continue
        for n, cut in cuts.items():
            one = statements[n]
            changed[one.text] = cut.left
            named = [entry for entry in one.cites if entry not in cited_in(cut.gone)]
            listed.setdefault(
                (place.label, cut.gone), OpenPoint(where=place.label, text=cut.gone, cites=named)
            )
        place.write(_without(place.text, statements, cuts))
    if not listed:
        return
    report.open_points = list(listed.values())
    _flags_follow(report, {was: now for was, now in changed.items() if was not in standing})


def _flags_follow(report: MalwareReport, changed: dict[str, str]) -> None:
    """The marks on a sentence follow what stays of it, and go with one that is gone."""
    rows = []
    for row in report.flagged_statements:
        left = changed.get(row.sentence)
        if left is None or row.left_out:
            rows.append(row)
        elif left and (row.label not in row.sentence or row.label in left):
            rows.append(row.model_copy(update={"sentence": left}))
    report.flagged_statements = rows
