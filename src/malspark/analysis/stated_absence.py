"""Which of its cited entries a claim gives for an absence, as its analyst states it.

A claim may cite an entry to say that something is not in it. The analyst says
so in the evidence line: the ids after the label ``NOT IN:`` are cited for what
is not there ("string at 0x4010 [ev_0002]; NOT IN: [ev_0007]"), every other id
is cited for what is. A finding says it in its ``not_in_ids``. Every reader that
asks whether a citation is given for an absence asks here first, and reads the
words of a statement only where it states nothing.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from malspark.analysis.evidence_quotes import quotations
from malspark.analysis.sandbox_sections import ITEM_ID_RE, is_item_id
from malspark.schemas.evidence import ENTRY_ID_RE

NOT_IN_LABEL = "NOT IN:"
# The word that says no entry is cited for an absence.
NONE_CITED = "NONE"

# The label in any case, its words apart by spaces or an underscore, with or
# without emphasis or code marks around it and before its colon. Every run is
# read possessively, so a long one is read once.
_LABEL_RE = re.compile(
    r"(?<![A-Za-z0-9])(?P<words>NOT(?:[ \t]++|_)IN)[ \t]*+[*_`]*+[ \t]*+:[*_`]*+",
    re.IGNORECASE,
)
# What a line quotes: a label written inside it is the quoted text's, not the
# analyst's. A quotation that holds the label alone is a mark around it.
_QUOTED_RE = re.compile(
    r"`[^`\n]{1,300}`|\"[^\"\n]{1,300}\"|“[^”\n]{1,300}”|(?<![\w'])'[^'\n]{1,300}'(?![\w'])"
)
# What a label stands after: "the name is not in: [ev_0007], it is in [ev_0002]" is a
# sentence and no label. One in capitals may also stand right before an id, a
# bracket or NONE, unless its sentence says "is NOT IN".
_LABEL_FOLLOWS = frozenset(";.,|]([\n—–-")
_MARKS = frozenset(" \t*_`")
_SAID_OF_RE = re.compile(r"\b(?:is|are|was|were|be|been|being)[\s*_`]*$", re.IGNORECASE)
_SAID_OF_REACH = 20
_VALUE_FOLLOWS_RE = re.compile(r"[\s*_`]*+(?:[\[(]|ev_\d|(none\b))", re.IGNORECASE)
# A label whose value says that no entry is cited for an absence, and says no more.
_NONE_RE = re.compile(
    r"[\s*_`(\[]*+(?:none|nothing|n/a|[—–-])[ \t*_`)\]]*+(?=[.;,\n]|$)", re.IGNORECASE
)
# Where a part of the line ends, and what a part holds beside its ids when it is a
# list of them and nothing else.
_PART_END_RE = re.compile(r"[;\n]|[.!?](?=\s|$)")
_JOINERS_RE = re.compile(r"(?:[\s\[\](),.*_`-]|\b(?:and|nor|or)\b)*+", re.IGNORECASE)


def _opens_a_part(text: str, at: int) -> bool:
    """Whether ``at`` begins the text, a line or an item of it, marks and spaces aside."""
    place = at - 1
    while place >= 0 and text[place] in _MARKS:
        place -= 1
    return place < 0 or text[place] in _LABEL_FOLLOWS


def holds_label(text: str) -> bool:
    """Whether ``text`` writes the label anywhere, in any spelling that is read as one."""
    return _LABEL_RE.search(text) is not None


def _value_follows(text: str, end: int) -> bool:
    """Whether an id, a bracket or NONE stands right after a label ending at ``end``."""
    return bool(
        _VALUE_FOLLOWS_RE.match(text, end) or ITEM_ID_RE.match(text[end : end + 60].lstrip())
    )


def without_labels(text: str) -> str:
    """``text`` with the words of every label it writes taken out, in any spelling read as one."""
    return _LABEL_RE.sub(" ", text)


def opens_with_label(line: str) -> bool:
    """Whether ``line`` begins with the label and its value, marks and spaces before it aside.

    "Not in: any run did it connect" and "Not in: none of the runs" are sentences
    and no label.
    """
    opening = line.lstrip(" \t*_`")
    label = _LABEL_RE.match(opening)
    if label is None:
        return False
    value = _VALUE_FOLLOWS_RE.match(opening, label.end())
    if value is not None and value[1]:
        return _NONE_RE.match(opening, label.end()) is not None
    return _value_follows(opening, label.end())


def _labels(text: str) -> list[tuple[int, int]]:
    """Where each ``NOT IN:`` label of an evidence line begins and ends."""
    found = list(_LABEL_RE.finditer(text))
    if not found:
        return []
    quoted = [
        (m.start(), m.end())
        for m in _QUOTED_RE.finditer(text)
        if not _LABEL_RE.fullmatch(m.group()[1:-1].strip())
    ]
    # A longer quotation, one that holds marks of its own or one over a line
    # break is a quotation too; one no mark closes is none here.
    quoted += [
        (begin, end)
        for begin, end in quotations(text)
        if text[end - 1] in '"”`' and not _LABEL_RE.fullmatch(text[begin + 1 : end - 1].strip())
    ]
    quoted.sort()
    labels: list[tuple[int, int]] = []
    place = 0
    for match in found:
        at, end = match.span()
        while place < len(quoted) and quoted[place][1] <= at:
            place += 1
        if place < len(quoted) and quoted[place][0] < at:
            continue
        if _opens_a_part(text, at) or (
            match.group("words").isupper()
            and _value_follows(text, end)
            and not _SAID_OF_RE.search(text[max(0, at - _SAID_OF_REACH) : at])
        ):
            labels.append((at, end))
    return labels


def _ids(text: str) -> list[str]:
    """The entry and sandbox item ids ``text`` writes, lower-cased, once each."""
    return list(
        dict.fromkeys(i.lower() for i in [*ENTRY_ID_RE.findall(text), *ITEM_ID_RE.findall(text)])
    )


def _only_ids(part: str) -> bool:
    """Whether ``part`` is a list of ids: ids, brackets, commas and joining words."""
    rest = ITEM_ID_RE.sub(" ", ENTRY_ID_RE.sub(" ", part))
    return rest != part and _JOINERS_RE.fullmatch(rest) is not None


def _reach(text: str, at: int, limit: int) -> int:
    """Where what a label ending at ``at`` governs ends, at most at ``limit``.

    At the end of its part (``_PART_END_RE``), and on over each next part that
    is a list of ids and nothing else: "NOT IN: [ev_0007]; string at 0x4010
    [ev_0002]" says nothing of ``ev_0002``.
    """
    end = _PART_END_RE.search(text, at, limit)
    while end is not None:
        following = _PART_END_RE.search(text, end.end(), limit)
        if not _only_ids(text[end.end() : following.start() if following else limit]):
            return end.start()
        end = following
    return limit


def stated_absences(evidence_ref: str) -> frozenset[str] | None:
    """The ids an evidence line cites for an absence, or ``None`` where it states nothing.

    The ids each label governs (:func:`_reach`), whatever words stand between
    them; one written anywhere else in the line too is cited for what is there.
    An empty set is a line that says none of its ids is ("NOT IN: none"). A label
    with neither ids nor that word after it states nothing.
    """
    text = str(evidence_ref or "")
    labels = _labels(text)
    if not labels:
        return None
    absent: list[str] = []
    elsewhere = [text[: labels[0][0]]]
    none_cited = False
    for number, (_at, end) in enumerate(labels):
        limit = labels[number + 1][0] if number + 1 < len(labels) else len(text)
        if _NONE_RE.match(text, end, limit):
            none_cited = True
            elsewhere.append(text[end:limit])
            continue
        reach = _reach(text, end, limit)
        absent.extend(_ids(text[end:reach]))
        elsewhere.append(text[reach:limit])
    if absent:
        return frozenset(absent) - frozenset(_ids("\n".join(elsewhere)))
    return frozenset() if none_cited else None


def only_cites(line: str) -> bool:
    """Whether ``line`` is a citation and no sentence: a list of ids and nothing else, or one that
    begins with the label and cites an id after it. A dash or a star may stand before either."""
    if _only_ids(line):
        return True
    return bool(_LABEL_RE.match(line.lstrip(" \t*_`-")) and stated_absences(line))


def ids_marked_absent(value: Any) -> list[str] | None:
    """A finding's ``not_in_ids`` as its analyst wrote it: the ids alone.

    A list, or one text of them. The word ``NONE`` alone says that none of the
    finding's ids is cited for an absence, and is kept as that word. Anything
    else, an empty list too, says nothing (``None``): an optional field left
    empty is no statement.
    """
    written = re.split(r"[,;\s]+", value) if isinstance(value, str) else value
    if not isinstance(written, list):
        return None
    said = [item.strip().strip("[]").strip() for item in written if isinstance(item, str)]
    ids = [item for item in said if ENTRY_ID_RE.fullmatch(item) or is_item_id(item)]
    if ids:
        return list(dict.fromkeys(ids))
    return [NONE_CITED] if any(item.upper() == NONE_CITED for item in said) else None


def absences_of(statement: Any) -> frozenset[str] | None:
    """The ids a claim or a finding cites for an absence, or ``None`` where it states nothing."""
    listed = getattr(statement, "not_in_ids", None)
    if listed:
        return frozenset(str(i).strip().lower() for i in listed if str(i).upper() != NONE_CITED)
    return stated_absences(str(getattr(statement, "evidence_ref", "") or ""))


def ids_as_line(ids: Iterable[str], absent: Iterable[str] = ()) -> str:
    """Ids as an evidence line writes them: ``[ev_0002]; NOT IN: [ev_0007]``.

    ``NONE_CITED`` among ``absent`` is written as the word it is.
    """
    there = ", ".join(f"[{i}]" for i in ids)
    missing = ", ".join(i if i == NONE_CITED else f"[{i}]" for i in absent)
    return "; ".join(p for p in (there, f"{NOT_IN_LABEL} {missing}" if missing else "") if p)
