"""A section that says what it did not read and denies what stands there.

A writer shown a run's processes without their command lines may say so, and that limits
what its section covers. It may not deny, in the same text, an act those lines would show:
who did not read a record cannot say what it does not hold. :func:`denials_without_reading`
finds the pair by its parts, each read by shape alone: a sentence saying that something was
not read, opened or shown for the section, and a sentence denying an act that cites no entry
it was read in. Where what was not read are records of a run, any such act is one they could
show; where it is anything else, the denial has to name it. The question asks for the denial
to go, never for the sentence saying what the section covers.

English texts of a model; one pass over the text.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from malspark.pipeline.events import safe_finding_value
from malspark.pipeline.validation import (
    DENIAL_WITHOUT_READING_CODE,
    Violation,
    _sentence_pieces,
)
from malspark.reporting.absence_answers import content_words, said_of
from malspark.schemas.evidence import entry_ids_in

_READ = (
    r"(?:read|opened|shown|examined|reviewed|inspected|provided|supplied|given|listed|carr(?:y|ied)"
    r"|includ(?:e|ed)|rel(?:y|ied)|visible|available)"
)
# What sets a reading in the section itself: "for this section", "read here".
_HERE = re.compile(
    rf"\b(?:this\s+(?:section|passage|subsection)|{_READ}\s+here|here\s+{_READ})\b", re.IGNORECASE
)
# A denial of the reading itself: "were not read", "no command line was shown", "not one of
# them is listed here". "No write appears in the records read here" denies the write.
_NOT_READ = re.compile(
    rf"(?:\bnot|\bnever|n't)\s+(?:(?!one\b)[\w'-]+\s+){{0,2}}?{_READ}\b"
    r"|\b(?:no|none|neither|not\s+one)\s+"
    r"(?:(?!(?:appears?|stands?|in|that|which|who)\b)[\w'-]+\s+){0,6}?"
    rf"(?:was|were|is|are|has\s+been|have\s+been)\s+{_READ}\b"
    rf"|\bwithout\s+(?:[\w'-]+\s+){{0,4}}?{_READ}\b|\bunread\b",
    re.IGNORECASE,
)
_READ_WORD = re.compile(rf"\b{_READ}\b", re.IGNORECASE)
# The records of a run: what shows an act of the sample.
_RUN_RECORD = re.compile(
    r"\b(?:process(?:es)?|command[\s-]lines?|command\s+text|commands|arguments?|launch(?:es)?|"
    r"sandbox|detonations?|traces?|event\s+logs?|api\s+calls?|signatures?)\b",
    re.IGNORECASE,
)
_ACT_NOUN = (
    r"(?:execution|invocation|launch|creation|deletion|modification|change|attempt|use|call|run|"
    r"start|write|injection)"
)
_ACT_VERB = (
    r"(?:execut(?:e|ed)|invoked?|launch(?:ed)?|run|start(?:ed)?|attributed?|observed?|seen|"
    r"performed|issued|recorded|used|called|written|created|deleted|added|changed|"
    r"carried\s+out)"
)
# A denial of an act: "no execution of", "did not attribute", "was never run". A noun that
# only says which section or row it is ("no launch record") names no act.
_DENIED_ACT = re.compile(
    rf"\bno\s+(?:[\w'-]+\s+){{0,3}}?{_ACT_NOUN}s?(?![\w-])(?!\s+(?:section|record|row|table|entry|entries|"
    rf"list|data|key|value)s?\b)"
    rf"|\b(?:did|does|do|was|were|is|are|has|have|had)\s+(?:not|never)\s+(?:[\w'-]+\s+){{0,2}}?"
    rf"{_ACT_VERB}\b",
    re.IGNORECASE,
)
_ASKS_WHETHER = re.compile(r"\bwhether\b", re.IGNORECASE)
# How much of each sentence the question shows, and the pairs one question names.
_SHOWN = 240


def _unread_here(sentence: str) -> bool:
    return (
        _NOT_READ.search(sentence) is not None
        and _HERE.search(sentence) is not None
        and _DENIED_ACT.search(_HERE.sub(" ", sentence)) is None
    )


def denials_without_reading(text: str) -> tuple[str, tuple[str, ...]] | None:
    """The first sentence of ``text`` saying a record was not read for the section, and the
    sentences denying an act it could show; ``None`` where the text holds no such pair."""
    sentences = [s.strip() for s, _begin, _end in _sentence_pieces(text) if s.strip()]
    denials = [
        s for s in sentences if not entry_ids_in(s) and denied_act(s) and not _unread_here(s)
    ]
    if not denials:
        return None
    for sentence in sentences:
        if not _unread_here(sentence):
            continue
        run = _RUN_RECORD.search(sentence) is not None
        named = content_words(_HERE.sub(" ", _READ_WORD.sub(" ", sentence))) - _GENERIC
        against = tuple(d for d in denials if run or said_of(d).count(named))
        if against:
            return sentence, against
    return None


# Words every section writes, which tie no two sentences.
_GENERIC = frozenset(
    "sample file code section run analysis evidence record records entry entries routine "
    "routines function functions text content contents".split()
)


def leaves_open(sentence: str) -> bool:
    """Whether ``sentence`` asks whether something is so, which denies nothing."""
    return _ASKS_WHETHER.search(sentence) is not None


def denied_act(sentence: str) -> bool:
    """Whether ``sentence`` denies an act: a question it leaves open denies none."""
    return _DENIED_ACT.search(sentence) is not None and not leaves_open(sentence)


def value_words(value: str) -> frozenset[str]:
    """The words a named value is made of, those every section writes left out."""
    return content_words(re.sub(r"(?<=[a-z])(?=[A-Z])|[^\w\s]|_", " ", value)) - _GENERIC


def denied_act_beside(text: str, begin: int, end: int, value: str) -> str:
    """The sentence of ``text`` denying an act of ``value``, or ``""``: the one standing at
    ``begin`` to ``end``, which states the value, or a later one of its paragraph sharing a
    word with it."""
    paragraph = text.find("\n\n", end)
    stated = text[begin:end].strip()
    words = value_words(value)
    for sentence, _b, _e in _sentence_pieces(
        text[begin : paragraph if paragraph >= 0 else len(text)]
    ):
        sentence = sentence.strip()
        if not denied_act(sentence):
            continue
        named = value.lower() in sentence.lower() or said_of(sentence).count(words)
        if sentence in stated or named:
            return sentence
    return ""


def _texts(payload: Any, path: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(payload, str):
        yield path, payload
    elif isinstance(payload, dict):
        for key, value in payload.items():
            yield from _texts(value, f"{path}.{key}" if path else str(key))


def denial_without_reading_violations(payload: Any) -> list[Violation]:
    """One question per text of a section's answer that denies an act and says the records
    that could show it were not read for the section."""
    out: list[Violation] = []
    for path, text in _texts(payload):
        pair = denials_without_reading(text)
        if pair is None:
            continue
        unread, denials = pair
        more = len(denials) - 1
        out.append(
            Violation(
                code=DENIAL_WITHOUT_READING_CODE,
                message=(
                    "You write what was not read for this section "
                    f"({safe_finding_value(unread[:_SHOWN])!r}) and also deny an act it could "
                    f"show ({safe_finding_value(denials[0][:_SHOWN])!r}"
                    + (f", and {more} more" if more else "")
                    + "). Who did not read a record cannot deny what it holds. Remove the denial, "
                    "or state only what this section covers."
                ),
                path=path,
                quoted=denials,
            )
        )
    return out
