"""Whether a part of the report says only which rules matched, or anything beside it.

"The scanner reports 'open remote shell' at 0x4760" repeats a tool's answer; a
report rests on a rule where its writer adds something. What is read is the
paragraph, the list item or the table cell a rule is named in, whole: it only
repeats matches where every clause of it says which rule matched, by which tool,
where and with which entry, or denies such a match
(``rule_match_statements.denial_reader``). Any other clause in it is the writer's,
and may rest on the match. A heading, and a line that ends in a colon, belong to
what stands under them.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from malspark.analysis.technique_ids import TECHNIQUE_WORD_RE
from malspark.schemas.evidence import ENTRY_ID_RE

# Where one clause ends and the next begins; "is X, not Y" is one.
_CLAUSE_RE = re.compile(
    r"[.!?:;][)\]\"'*]*+\s+(?:and\s+)?|"
    r",\s+(?!(?:and\s+)?(?:(?:is|are|was|were)\s+)?not\b)(?:and\s+)?|"
    r"(?<!\s)\s++(?=(?:which|so|because|since|therefore|thus|hence|where|while|when)\b)|"
    r"(?<!\s)\s++and\s++"
    r"(?=(?:the\s+)?[\w'-]+\s+(?:\w+\s+)?(?:match|report|label|flag|tag|list)(?:e?s|ed)\b)",
    re.IGNORECASE,
)
# A word of any script: one that is not read here is the writer's.
_WORD_RE = re.compile(r"[^\W\d_][^\W_]*")
_PLACE_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_OF_A_MATCH_RE = re.compile(r"(?:rule|match|hit|label|tag|flag)(?:e?s|led|ged)?", re.IGNORECASE)
_REPORTS_RE = re.compile(
    r"(?:report|label|list|flag|tag|name|match|record|raise|assert|carr|mark|map|cover|"
    r"assign)(?:s|es|ed|led|ged|ped|y|ies|ied)?",
    re.IGNORECASE,
)
_VERBS = frozenset("is are was were be been has have".split())
# What joins the words of a report and says nothing by itself.
_JOINING = _VERBS | frozenset(
    "a an the this that these those it its them both all two three four five six seven eight "
    "nine ten twenty some several many other further following also one once twice and or at in "
    "on of to for from by with under as about including offset offsets address addresses place "
    "places routine routines function functions sample file binary entry entries item items row "
    "rows".split()
)

_ITEM_RE = re.compile(r"\s*(?:[-*+•–]|\(?(?:\d{1,3}|[A-Za-z])[.)])\s+")
_HEADING_RE = re.compile(r"\s{0,3}#{1,6}\s")
_CELL_END_RE = re.compile(r"(?<!\\)\|")


def _words(text: str) -> list[str]:
    return [found.group(0).lower() for found in _WORD_RE.finditer(text)]


def _shortened(rules: Iterable[str]) -> set[str]:
    """Each rule's name, and it without its last words where three words are left."""
    out: set[str] = set()
    for name in rules:
        words = name.split()
        out.update(" ".join(words[:size]) for size in range(min(3, len(words)), len(words) + 1))
    return out - {""}


def _blocks(text: str) -> Iterator[tuple[str, str]]:
    """``text`` as its headings, paragraphs, list items and table rows, each with its kind.

    An item holds the lines and the items indented under it.
    """
    kind, lines, indent, gap = "", [""], 0, False
    for line in text.split("\n"):
        if not line.strip():
            gap = True
            continue
        at = len(line) - len(line.lstrip())
        under = kind == "item" and at > indent
        if _HEADING_RE.match(line):
            begins = "heading"
        elif line.lstrip().startswith("|"):
            begins = "row"
        elif not under and _ITEM_RE.match(line):
            begins = "item"
        else:
            begins = "paragraph" if kind in ("", "heading") or (gap and not under) else ""
        if begins:
            if kind:
                yield kind, "\n".join(lines)
            kind, lines, indent = begins, [], at
        lines.append(line)
        gap = False
    if kind:
        yield kind, "\n".join(lines)


class MatchReader:
    """Reads parts of a report for what they say beside that ``rules`` of ``engines`` matched."""

    def __init__(self, rules: Iterable[str], engines: Iterable[str]) -> None:
        from malspark.pipeline.rule_match_statements import denial_reader

        names = list(rules)
        # A sentence may leave out the end of a rule's name.
        every = sorted({*names, *_shortened(names)} - {""}, key=len, reverse=True)
        self._rules = re.compile(
            r"(?<!\w)(?:" + "|".join(map(re.escape, every)) + r")(?!\w)", re.IGNORECASE
        )
        self._tools = {word for engine in engines for word in _words(str(engine))}
        self._denies = denial_reader(every, self._tools)

    def parts(self, text: str) -> Iterator[tuple[str, bool]]:
        """Each part of ``text``, with whether it says nothing but that rules matched.

        A table's row is one part: it says no more where no cell that names a
        rule does.
        """
        heading: bool | None = False
        lead: bool | None = False
        before = ""
        for kind, part in _blocks(text):
            if kind == "heading":
                heading = lead = self._read(part, False)
            elif kind == "row":
                cells = [c for c in _CELL_END_RE.split(part) if self._rules.search(c)]
                yield part, all(self._read(cell, lead) is not None for cell in cells)
            else:
                if kind == "paragraph" and before in ("item", "row"):
                    lead = heading
                marker = _ITEM_RE.match(part) if kind == "item" else None
                read = self._read(part[marker.end() :] if marker else part, lead)
                yield part, read is not None
                if part.rstrip(" \t*_").endswith(":"):
                    lead = read
                elif kind == "paragraph":
                    lead = heading
            before = kind

    def _read(self, text: str, reported: bool | None) -> bool | None:
        """Whether a match is reported up to the end of ``text``, or ``None`` where more is said.

        ``reported`` is the same of what ``text`` stands under. A rule's name
        that no report comes before is no report.
        """
        if reported is None:
            return None
        for clause in _CLAUSE_RE.split(" ".join(text.split())):
            bare = self._rules.sub(" ", clause)
            for given in (ENTRY_ID_RE, TECHNIQUE_WORD_RE, _PLACE_RE):
                bare = given.sub(" ", bare)
            words = _words(bare)
            if self._opens_with_a_match(words) and all(map(self._says_nothing, words)):
                reported = True
            elif self._denies(clause):
                continue
            elif (
                not all(map(self._says_nothing, words))
                or not _VERBS.isdisjoint(words)
                or (not reported and self._rules.search(clause))
            ):
                return None
        return reported

    def _says_nothing(self, word: str) -> bool:
        return (
            word in _JOINING
            or word in self._tools
            or bool(_OF_A_MATCH_RE.fullmatch(word) or _REPORTS_RE.fullmatch(word))
        )

    def _opens_with_a_match(self, words: list[str]) -> bool:
        """Whether a clause opens with the tool or the match and then says it was reported."""
        for at, word in enumerate(words):
            if word in self._tools or _OF_A_MATCH_RE.fullmatch(word):
                return any(_REPORTS_RE.fullmatch(later) for later in words[at:])
            if word not in _JOINING:
                return False
        return False
