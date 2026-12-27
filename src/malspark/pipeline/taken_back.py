"""A claim an analyst says in prose that it takes back, asked about once.

A claim of the answer in force that a revision does not write again stands,
and only a ``WITHDRAW CLAIM <n>: <reason>`` line takes one out
(``revision_merge``). An analyst that writes "my earlier claim 3 is withdrawn"
instead means a claim, or one part of a claim that says more, or a claim under
the numbers of another round's answer: no reading of the sentence settles
which, so nothing is taken out on one. The analyst is asked, once a revision,
with its own sentences and the claims that would stand, and its ``WITHDRAW``
lines are read as any are. A claim it does not name stands.

:data:`TAKE_OUT_RULE` is what a debate round tells an analyst beforehand, so
that a claim it takes back is named where it is written.
"""

from __future__ import annotations

import bisect
import logging
import re
from collections.abc import Collection, Sequence
from typing import Any

from malspark.agents.claim_headings import CLAIM_HEAD_RE, LINE_PREFIX, WITHDRAW_LINE_RE
from malspark.pipeline.retry_merge import read_withdrawals

logger = logging.getLogger(__name__)

# The rule a revision answers under, told with the mediator's feedback.
TAKE_OUT_RULE = (
    "Your answer keeps every claim of your original report that you do not write again, as it is. "
    "To take one out, write a line WITHDRAW CLAIM <n>: <reason>, where <n> is the claim's place "
    "among the claims of your original report, counted from 1; a sentence that says a claim is "
    "withdrawn takes nothing out."
)

# The sentences the question opens over the analyst's answer with, once answered.
ANSWERED_HEAD = "Asked which claims these words take back, the analyst answered:"

_FIELD_LINE_RE = re.compile(
    r"^" + LINE_PREFIX + r"(?:EVIDENCE|CONFIDENCE|TECHNIQUE)[ \t*_]*+:", re.IGNORECASE
)
_TAKES_BACK_RE = re.compile(r"\b(?:withdr[ae]w|retract)\w*+", re.IGNORECASE)
# The analyst's own: a first-person word, or a claim of an earlier answer.
_OWN_RE = re.compile(
    r"\b(?:I|we|my|our|mine|own)\b|\b(?:old|earlier|previous|original|round[-\s]?\d++)\s++claims?\b",
    re.IGNORECASE,
)
# What is taken back is something the answer in force states: a claim, a
# statement, or words of it quoted.
_STATED_RE = re.compile(r"\b(?:claims?|statements?)\b|[\"“]", re.IGNORECASE)
# A dispute taken back is no claim: "My dispute of it is withdrawn".
_A_DISPUTE_RE = re.compile(
    r"\b(?:withdr[ae]w|retract)\w*+\s++(?:[\w'’-]++\s++){0,3}(?:disputes?|objections?)\b"
    r"|\b(?:disputes?|objections?)\s++(?:(?:is|are|was|were|has|have|been|now|also)\s++)*+"
    r"(?:withdrawn|retracted)\b",
    re.IGNORECASE,
)
_NUMBER_RE = re.compile(r"\bclaims?+\s*+#?(\d++)", re.IGNORECASE)
_SENTENCE_END_RE = re.compile(r"[.!?](?:[\"”)*_]*+)(?=\s|$)")
# How much of a line is quoted on each side of the word, in characters.
_QUOTED_REACH = 400


def _said(line: str, start: int, end: int) -> str:
    """The sentence of ``line`` that holds ``start`` to ``end``, with the one before it.

    The sentence before is where the claim stands when the word opens one of
    its own ("My claim 2 says X. Withdrawn."). Read within
    :data:`_QUOTED_REACH` characters of the word, a cut end marked.
    """
    low, high = max(0, start - _QUOTED_REACH), min(len(line), end + _QUOTED_REACH)
    before = [m.end() for m in _SENTENCE_END_RE.finditer(line, low, start)]
    after = _SENTENCE_END_RE.search(line, end, high)
    first = before[-2] if len(before) > 1 else low
    last = after.end() if after is not None else high
    text = line[first:last].strip()
    return (
        ("…" if first == low and low else "")
        + text
        + ("…" if last == high and high < len(line) else "")
    )


def taken_back_in_prose(answer: str) -> tuple[str, ...]:
    """The sentences of ``answer`` that take back something of the analyst's own, as written.

    A ``WITHDRAW`` line is no prose, and a sentence whose every claim number a
    line of the same answer withdraws is settled by it. A sentence with no word
    of the analyst's own ("Triage claim 4 was withdrawn") speaks of another's.
    One sentence per line of the answer and place it says so, each once.
    Linear in the answer.
    """
    settled = _settled(answer)
    found: dict[str, None] = {}
    for line in str(answer or "").splitlines():
        if WITHDRAW_LINE_RE.match(line) or _FIELD_LINE_RE.match(line):
            continue
        heading = CLAIM_HEAD_RE.match(line)
        body = line[heading.end() :] if heading is not None else line
        until = 0
        for match in _TAKES_BACK_RE.finditer(body):
            if match.start() < until:
                continue
            said = _said(body, match.start(), match.end())
            until = match.end() + _QUOTED_REACH
            if not (_OWN_RE.search(said) and _STATED_RE.search(said)) or len(
                _A_DISPUTE_RE.findall(said)
            ) >= len(_TAKES_BACK_RE.findall(said)):
                until = match.end()
                continue
            numbers = [int(n) for n in _NUMBER_RE.findall(said) if len(n) <= _DIGITS]
            if numbers and all(_in_one(settled, number) for number in numbers):
                continue
            found.setdefault(" ".join(said.split()))
    return tuple(found)


# A claim number longer than this names none.
_DIGITS = 6


def _settled(answer: str) -> list[tuple[int, int]]:
    """The claim numbers ``answer``'s ``WITHDRAW`` lines name, as ranges in order and apart."""
    out: list[tuple[int, int]] = []
    for low, high in sorted((int(low), int(high)) for low, high, _reason in _bounded(answer)):
        if out and low <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], high))
        else:
            out.append((low, high))
    return out


def _in_one(ranges: Sequence[tuple[int, int]], number: int) -> bool:
    at = bisect.bisect_right(ranges, (number, float("inf"))) - 1
    return at >= 0 and ranges[at][0] <= number <= ranges[at][1]


def _bounded(answer: str) -> list[tuple[str, str, str]]:
    return [
        row
        for row in read_withdrawals(answer).claims
        if len(row[0]) <= _DIGITS and len(row[1]) <= _DIGITS
    ]


def taken_back_question(sentences: Sequence[str], standing: Sequence[tuple[int, str]]) -> str:
    """The question: the analyst's ``sentences`` and the claims that would stand, by number."""
    said = "\n".join(f"- {sentence}" for sentence in sentences)
    claims = "\n".join(f"{number}. {' '.join(str(text).split())}" for number, text in standing)
    return (
        "Your revision says that it takes something back:\n"
        f"{said}\n\n"
        "It wrote no line that takes a claim out for this, so each claim below, from your answer "
        "before the revision, still stands as it is:\n"
        f"{claims}\n\n"
        "Which of these claims, by the numbers of this list, do your words take back? For each, "
        "write one line:\n"
        "WITHDRAW CLAIM <number>: <reason>\n"
        "Name a claim only where nothing it says still holds, or where your revision states "
        "elsewhere what still holds of it. A claim you do not name stays. If your words take none "
        "of them back, write NONE."
    )


def answered_lines(reply: str, standing: Collection[int]) -> tuple[str, ...]:
    """The ``WITHDRAW`` lines ``reply`` writes for claims of ``standing``, one per claim.

    Read as any such line is (``retry_merge.read_withdrawals``); a number that
    is not in the list asked about takes nothing out.
    """
    out: dict[int, str] = {}
    for low, high, reason in _bounded(reply):
        for number in sorted(standing):
            if int(low) <= number <= int(high):
                out.setdefault(number, f"WITHDRAW CLAIM {number}: {reason}".rstrip(" :"))
    return tuple(out[number] for number in sorted(out))


def with_take_out_rule(directive: str, in_force: Any) -> str:
    """``directive`` with :data:`TAKE_OUT_RULE` after it, where a claim is in force."""
    if not list(getattr(in_force, "claims", None) or []):
        return directive
    return f"{directive}\n\n{TAKE_OUT_RULE}" if directive else TAKE_OUT_RULE


def with_claims_taken_back(agent: Any, result: Any, in_force: Any, revision_round: int) -> Any:
    """``result`` (a revision's text and answer) with the lines its analyst writes when asked.

    The analyst is asked (``BaseAnalyst.claims_it_takes_back``) only where its
    text takes something of its own back in prose and claims of the answer in
    force would stand beside the ones it writes. Its ``WITHDRAW`` lines are put after the text,
    under a sentence that says they were asked for, so the merge reads them and
    the record shows them. Never raises: with no answer the revision is as
    written, and every claim stands.
    """
    from malspark.pipeline.revision_merge import claims_left_unread_of, merge_revision

    try:
        text, revision = result
        ask = getattr(agent, "claims_it_takes_back", None)
        sentences = taken_back_in_prose(text)
        if not sentences or not callable(ask) or not list(revision.claims or []):
            return result
        merge = merge_revision(
            in_force,
            revision,
            text,
            revision_round,
            claims_unread=claims_left_unread_of(revision),
        )
        if not merge.carried:
            return result
        reply = ask(taken_back_question(sentences, merge.carried))
        if not isinstance(reply, str):
            return result
        lines = answered_lines(reply, [number for number, _sentence in merge.carried])
    except Exception as exc:  # noqa: BLE001 — a question not asked takes nothing out
        logger.warning(
            "The claims a revision takes back were not asked about (%s).", type(exc).__name__
        )
        return result
    logger.info(
        "The %s analyst took something back in %d sentence(s) that no line names; asked, it "
        "takes out %d of the %d claim(s) that stood.",
        getattr(agent, "name", "?"),
        len(sentences),
        len(lines),
        len(merge.carried),
    )
    if not lines:
        return result
    return "\n".join([str(text).rstrip(), "", ANSWERED_HEAD, *lines, ""]), revision
