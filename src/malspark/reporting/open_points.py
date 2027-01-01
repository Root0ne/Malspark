"""What the analysis left open leaves the report's prose and is listed in the evidence bundle.

Two kinds of statement say how far the analysis went and are no finding on the file: that it did
not read something ("the callers were not read"), and that a question is open ("how the file was
obtained is not recorded", "its role is not established"). Once every check and rewrite is done,
:func:`move_open_points` takes such a sentence out of the sections, or the clause at its end that
says so, and keeps each on the report for the bundle's list.

Everything else stays, and in doubt a sentence does: a caveat on a finding or a value, a
behaviour denied, whether something worked in a run, what a program or a text says
(``absence_answers.leaves_unsettled``), the last of a list of clauses, a quoted text, and what
holds a value, or asks of a behaviour, the report names nowhere else. A sentence stays as well
where its text would be empty without it, or where the one after it points back to it. One pass
over each text; no model is asked.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from malspark.reporting.absence_answers import (
    CONCLUDES,
    NOT_AT_HAND,
    NOTHING_SHOWN,
    STATING_VERB,
    asks_of_unsaid,
    carries_negation,
    depends_or_is_said,
    leaves_unsettled,
    said_of,
)
from malspark.reporting.models import MalwareReport, OpenPoint
from malspark.reporting.sentence_ends import FACT_AFTER
from malspark.reporting.statement_nature import only_names_its_topic
from malspark.reporting.statements import (
    SECTION,
    Place,
    Statement,
    _only_ids,
    _record_of,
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

# A span of code in a line, in one backtick or two.
_CODE = r"(?<!`)(?:`[^`\n]+`|``(?:[^`\n]|`(?!`))+``)(?!`)"
_CODE_SPAN = re.compile(_CODE)
# A text set apart, whose words are not the sentence's own.
_APART = re.compile(
    rf"{_CODE}|\"[^\"\n]{{1,400}}\"|“[^“”\n]{{1,400}}”|«[^«»\n]{{1,400}}»"
    r"|(?<!\w)'[^'\n]{1,400}'(?!\w)"
    r"|\([^()\n]{1,400}\)|\[[^\[\]\n]{1,400}\]"
)
# Where a clause of its own begins. After "and" and before "whose" one begins only where a
# statement stands before it (``STATING_VERB``): else the word joins two things of one clause ("A
# and B were not read"). What "which" and "whose" say ends at the next comma.
_JOINT = re.compile(
    r";\s+(?:(?P<led>and\s+so|and|but|so)\s+)?|,?\s{1,4}(?P<word>but|(?:and\s+)?so|although|though|while|whereas|because"
    r"|since)\s+|,?\s{1,4}(?P<and>and)\s+|(?P<of>,\s+which|,?\s{1,4}whose)\s+|\s[—–]\s+"
    r"|(?P<colon>:)\s+",
    re.IGNORECASE,
)
_NOT_DONE = re.compile(
    r"(?:is|are|was|were|has|have|does|do|did|could|can)\s*not\b|remains?\b", re.IGNORECASE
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
# A clause in which the analysis speaks of itself: an unread listing may be its reason.
_WE_SPEAK = re.compile(r"\b(?:we|confidence)\b", re.IGNORECASE)
# What begins with such a word is no sentence of its own, and what stands behind it hangs on it.
_SUBORDINATE = re.compile(
    r"^\W*(?:although|though|while|whereas|because|since|if|when|where|whether|how|what|which)\b",
    re.IGNORECASE,
)
_ASKS = re.compile(r"\W*(?:whether|how|what|which|who|where|when|why)\b", re.IGNORECASE)
# The bracket a text ends with.
_LAST_BRACKET = re.compile(r"[\[(]([^\[\]()\n]*)[\])]\Z")
_BRACKET_WITHIN = 400
_A_BRACKET = re.compile(r"[\[(]([^\[\]()\n]*)[\])]")
# What begins by pointing back at the sentence before it: a word that does, or one behind at most
# three others ("Because of this", "Only then"); and what points at all it said and so at the
# clause at its end too.
_AFTER = r"(?:[\w'-]+,?\s+){0,3}?"
_THIS = r"this|that|these|those|such|them|then|therefore|thus|hence|the\s+gap"
_ALL_SAID = (
    rf"{_AFTER}(?:{_THIS})|both|neither|(?:even\s+)?so|otherwise|(?:as|in)\s+(?:a\s+)?"
    r"(?:result|consequence)|consequently|accordingly|still|yet|nevertheless|nonetheless"
    r"|the\s+(?:latter|former)"
)
_POINTS_AT_ALL = re.compile(rf"\W*(?:{_ALL_SAID})\b", re.IGNORECASE)
_POINTS_BACK = re.compile(
    rf"\W*(?:{_ALL_SAID}|{_AFTER}it|its|they|their|either|however|but|instead|nor|the\s+same)\b",
    re.IGNORECASE,
)
_NO_SENTENCE = re.compile(r"[ \t]*(?:>|\||#{1,6}[ \t]|```|~~~)")
_MARKER = re.compile(r"[ \t]*(?:[-*+•]|\d{1,3}[.)])[ \t]+")
_CODE_LINE = re.compile(r" {4}|\t")
_BREAK = re.compile(r"\r?\n")
_FENCE = re.compile(r"[ \t]*(?:```|~~~)")
# A quotation over the lines of one paragraph. One that is never closed runs to its end.
_QUOTATION = re.compile(
    r"\"(?:[^\"\n]|\n(?![ \t]*\n))*\"?|“(?:[^“”\n]|\n(?![ \t]*\n))*”?"
    r"|«(?:[^«»\n]|\n(?![ \t]*\n))*»?|(?<!\w)'[^'\n]+'(?!\w)"
)
# A mark of emphasis, a tag, a quote or a bracket left in a clause: what opened or closes it
# stands outside, or it holds words of its own.
_MARKED = re.compile(r"[*<>~|\"“”«»()\[\]]|(?<!\w)_|_(?!\w)")
# The end of one sentence inside what was cut as one ("… not read [ev_0001].The store …").
_TWO_IN_ONE = re.compile(r"[.!?]_*\s*[A-Z]")
# What a word is made of, and what makes it a value: an address, a function, a file, an option,
# the name of an algorithm, a number of three digits or more.
_WORD = re.compile(r"[^\s,;()\[\]\"“”`<>|]+")
_IS_VALUE = re.compile(
    r"(?=.*[A-Za-z])(?:.*\d|.*[_/\\]|.+[A-Z]|.*\w\.\w|--?[A-Za-z])|[A-Z]|\d{3}", re.DOTALL
)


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
    verbs = [found.start() for found in STATING_VERB.finditer(plain)]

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


def _open_clauses(parts: Sequence[_Part], clauses: Sequence[str]) -> list[bool]:
    """Which clauses are open points. A conclusion is one only where the clause before it is open
    or denies something, which is its ground; a reason only where that clause is open or the
    analysis speaks of itself in it. What stands before may allow more than the forms of a clause
    of its own: a conclusion on a behaviour, and behind an open point its plain reason or that
    nothing is shown."""
    out: list[bool] = []
    before, is_open = "", False
    for part, clause in zip(parts, clauses, strict=True):
        concludes, reason = part.word.endswith("so"), part.word in ("because", "since")
        more = [CONCLUDES] if concludes else []
        if is_open and reason:
            more.append(NOT_AT_HAND)
        if is_open and (concludes or (part.word == "and" and clause[:3].lower() == "no ")):
            more.append(NOTHING_SHOWN)
        # The relative word is the clause's subject.
        said = f"which {clause}" if part.word.endswith("which") else clause
        rests = is_open or not (
            (concludes and not carries_negation(before))
            or (reason and not _WE_SPEAK.search(before))
        )
        is_open = rests and leaves_unsettled(said, *more)
        out.append(is_open)
        before = clause
    return out


def _ends_a_list(sound: str, word: str) -> bool:
    """Whether the clause behind ``sound`` is the last of a list, which breaks off without it:
    one opened by a colon, or clauses set apart by commas before an "and"."""
    if word.endswith("so"):
        return False
    if ": " in sound:
        return True
    before, comma, last = sound.rpartition(",")
    return (
        word == "and"
        and bool(comma)
        and STATING_VERB.search(before) is not None
        and STATING_VERB.search(last) is not None
        and not _SUBORDINATE.match(last)
    )


def _sound_end(plain: str) -> int | None:
    """Where the part of a sentence ends that says something beside what is open: its length
    where nothing is taken from its end, 0 where nothing sound is left, ``None`` where that
    cannot be told."""
    parts = _parts(plain)
    clauses = [plain[one.begin : one.end] for one in parts]
    is_open = _open_clauses(parts, clauses)
    left = len(parts)
    while left and is_open[left - 1]:
        left -= 1
        if _may_state(clauses[left]):
            return None
    if not left:
        return 0
    if left == len(parts):
        return len(plain)
    sound, joint = plain[: parts[left - 1].end], parts[left]
    if left == 1 and joint.word == ":" and len(sound.split()) <= _LABEL_WORDS:
        return 0
    # "How it came and where it was first seen is not recorded": one open point.
    if left == 1 and _ASKS.match(sound) and _ASKS.match(clauses[1]):
        return 0 if leaves_unsettled(f"{sound} is not known") else None
    if joint.word == ":" or _SUBORDINATE.match(sound) or _ends_a_list(sound, joint.word):
        return None
    # "It skips rows whose content was not read": which rows, and no remark on them.
    if joint.word.strip() == "whose":
        return None
    apart = ";" in plain[len(sound) : joint.begin]
    return None if depends_or_is_said(sound) and not apart else len(sound)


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
    plain = _plain(said[first:stop])
    if _TWO_IN_ONE.search(plain):
        return None
    end = _sound_end(plain)
    if end is None or end == stop - first or _holds_marks(said[first + end : stop]):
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


def _holds_marks(gone: str) -> bool:
    """Whether what goes holds a mark that belongs to what stays, or words in brackets."""
    bare = _A_BRACKET.sub(
        lambda found: "" if _only_ids(found.group(1)) else found.group(), _CODE_SPAN.sub("", gone)
    )
    return _MARKED.search(bare) is not None


def _words(text: str) -> Iterator[str]:
    """The words of ``text`` without the marks around them."""
    for found in _WORD.finditer(text):
        if word := found.group().strip(".:!?'’*…").removesuffix("'s").removesuffix("’s"):
            yield word


def _values_in(text: str) -> set[str]:
    """What of ``text`` is a value: every word of a code span, and each word whose form is that
    of an address, a name or an option, in small letters. The first word and a cited id are not."""
    out = {word.lower() for span in _CODE_SPAN.findall(text) for word in _words(span)}
    for n, word in enumerate(_words(text)):
        if _IS_VALUE.match(word) and not (n == 0 and word[1:].islower()) and not cited_in(word):
            out.add(word.lower())
    return out


def _untouched(text: str, statements: Sequence[Statement]) -> set[int]:
    """The statements of one text that stand in a quotation, a code span, a quoted block, a table
    or a block of code, by their place among them."""
    spans: list[tuple[int, int, bool]] = []
    at, fenced, block = 0, False, False
    for line in text.splitlines(keepends=True):
        marker = _MARKER.match(line)
        opens = line[marker.end() :] if marker else line.lstrip()
        fence = _FENCE.match(opens) is not None
        # A quoted block and a table go on to the next empty line.
        block = bool(line.strip()) and (block or opens.startswith((">", "|")))
        if fence or fenced or block or "|" in line or (_CODE_LINE.match(line) and not marker):
            spans.append((at, at + len(line), False))
        fenced = fenced != fence
        at += len(line)
    spans += [(*found.span(), True) for found in _CODE_SPAN.finditer(text)]
    plain = _CODE_SPAN.sub(lambda found: "_" * len(found.group()), text)
    spans += [(*found.span(), True) for found in _QUOTATION.finditer(plain)]
    begins = [one.start for one in statements]
    out: set[int] = set()
    for start, end, quoted in spans:
        for n in range(max(bisect_right(begins, start) - 1, 0), bisect_left(begins, end)):
            one = statements[n]
            whole = quoted and one.start <= start and end <= one.end
            if not whole and one.start < end and start < one.end:
                out.add(n)
    return out


def _open_in(text: str, statements: Sequence[Statement]) -> dict[int, _Cut]:
    """What each statement of one text says of the analysis alone, by its place among them."""
    apart = _untouched(text, statements)
    return {
        n: cut
        for n, one in enumerate(statements)
        if n not in apart and (cut := _cut_of(one.text)) is not None
    }


def _cuts(text: str, statements: Sequence[Statement], found: dict[int, _Cut]) -> dict[int, _Cut]:
    """Those of ``found`` the text can do without."""
    found = dict(found)
    # From the last on: whether the sentence after one stays is known by then.
    following: Statement | None = None
    for n in range(len(statements) - 1, -1, -1):
        one, cut = statements[n], found.get(n)
        if (
            cut is not None
            and following is not None
            and (
                _POINTS_AT_ALL
                if cut.left or "\n" in text[one.end : following.start]
                else _POINTS_BACK
            ).match(following.text)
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
    than the line that opens it says ("Two were seen:"). So does a paragraph behind a colon."""
    line: list[int] = []
    bare = listing = colon = False
    for n, one in enumerate(statements):
        line.append(n)
        if n + 1 < len(statements) and "\n" not in text[one.end : statements[n + 1].start]:
            continue
        gone = [m for m in line if m in found and not found[m].left]
        stays = [statements[m] for m in line if m not in gone]
        listing = colon or listing and _MARKER.match(statements[line[0]].text) is not None
        says = any(at.states and not only_names_its_topic(at.text) for at in stays)
        if gone and not says and (stays or bare or listing):
            for m in gone:
                del found[m]
            says = True
        bare = not says and (bool(stays) or bare)
        colon = statements[line[-1]].text.rstrip(" *_").endswith(":")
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
            end = _past_break(text, end)
            if not start or text.endswith(("\n\n", "\n\r\n"), 0, start):
                end = _past_break(text, end)
        pieces.append(text[at : max(at, start)])
        at = max(at, end)
    pieces.append(text[at:])
    return "".join(pieces).rstrip()


def _past_break(text: str, at: int) -> int:
    """The place behind the line break that stands at ``at``, or ``at`` where none does."""
    found = _BREAK.match(text, at)
    return found.end() if found else at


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
    the platform's own fallback summary is not read.

    The list stands on the report before the first text is written, so a fault on the way loses
    no text."""
    places = places_of(report, narrative_written=narrative_written)
    read = [(place, statements_in(place)) for place in places]
    may_go = [_open_in(at.text, held) if _read_here(at) else {} for at, held in read]
    stands: set[str] = set()
    for (place, statements), found in zip(read, may_go, strict=True):
        stands.update(word.lower() for word in _words(place.subject))
        for n, one in enumerate(statements):
            left = found[n].left if n in found else one.text
            stands.update(word.lower() for word in _words(left))

    said = said_of(" ".join(stands))
    listed: dict[tuple[str, str, str], OpenPoint] = {}
    changed: dict[str, str] = {}
    standing: set[str] = set()
    texts: list[tuple[Place, str]] = []
    unsaid: list[tuple[Place, set[str]]] = []
    for (place, statements), found in zip(read, may_go, strict=True):
        found = {
            n: cut
            for n, cut in found.items()
            if _values_in(cut.gone) <= stands and not asks_of_unsaid(cut.gone, said)
        }
        cuts = _cuts(place.text, statements, found) if found else {}
        standing.update(one.text for n, one in enumerate(statements) if n not in cuts)
        if not cuts:
            continue
        for n, cut in cuts.items():
            one = statements[n]
            changed[one.text] = cut.left
            named = [entry for entry in one.cites if entry not in cited_in(cut.gone)]
            listed.setdefault(
                (place.label, cut.gone, cut.left),
                OpenPoint(where=place.label, text=cut.gone, left=cut.left, cites=named),
            )
        text = _without(place.text, statements, cuts)
        texts.append((place, text))
        gone = {entry for cut in cuts.values() for entry in cited_in(cut.gone)}
        unsaid.append((place, gone - set(cited_in(text))))
    if not listed:
        return
    report.open_points = list(listed.values())
    for place, text in texts:
        if place.write is not None:
            place.write(text)
    for place, ids in unsaid:
        _cites_follow(report, place, ids)
    _flags_follow(report, {was: now for was, now in changed.items() if was not in standing})


def _cites_follow(report: MalwareReport, place: Place, unsaid: set[str]) -> None:
    """An entry only what is gone cited leaves the section's own list with it: a renderer prints
    that list at the section's end, behind a sentence the entry does not show."""
    record = _record_of(report, place.id) if place.kind == SECTION else None
    refs = getattr(record, "evidence_refs", None)
    if record is not None and refs and unsaid:
        record.evidence_refs = [one for one in refs if one.strip().lower() not in unsaid]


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
