"""What the run's analysts wrote that denies something of a matched rule, beside the match.

A rule tool's answer names a rule and the places its pattern stands. An analyst
who reads the code there may find something else, and says so in a claim; the
pack's line, which every later model reads, keeps the rule's name alone. This
module sets the two together: each sentence of a claim in force that denies
something (``coverage.states_a_negative``) of a matched rule is quoted under the
pack with the analyst's label. A sentence speaks of a rule where it writes the
rule's full name, or a place the rule matched at together with a word of its
name or a word for a match. One that only says the place was not read denies
nothing of it. Nothing is decided: whether the sentence refutes the match is the
reader's to judge, and the match stays listed.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from malspark.agents.tool_fence import quoted_value
from malspark.analysis.coverage import states_a_negative
from malspark.reporting.claim_coverage import addresses_in, claims_in_force
from malspark.reporting.rule_matches_said import names_in, sentences_of

HEADING = (
    "What analysts of this run wrote about matched rules, each a sentence that denies "
    "something, quoted; weigh it with the match it names:"
)
# How many sentences are shown for one rule, those that name the fewest places
# first: a sentence on one place says more of it than a list of places does.
PER_RULE = 3
# The most characters of one sentence that are quoted.
_SENTENCE_CHARS = 320
# Image bases differ by whole steps of this, so an address and an offset from
# the base agree below it.
_BASE_STEP = 1 << 20
# A sentence about the match itself, whatever the rule is called.
_OF_A_MATCH = re.compile(r"\b(?:rules?|rows?|match(?:es|ed)?|hits?)\b", re.IGNORECASE)
# The place was not looked at: no word on what stands there.
_NOT_LOOKED_AT = re.compile(
    r"\bunread\b|\b(?:not|never|nor)\s+(?:been\s+|yet\s+|be\s+)?"
    r"(?:read|checked|decompiled|disassembled|examined|inspected|traced|covered)\b",
    re.IGNORECASE,
)
_WORD = re.compile(r"[a-z0-9]{3,}")
# Words of rule names that say nothing of what the rule looks for.
_COMMON_WORDS = frozenset(
    "and check code contain data file for from function get reference set the using via windows "
    "with".split()
)


@dataclass
class Statement:
    """One sentence of a claim, with the rules and the matched places it names."""

    label: str
    sentence: str
    places_named: int
    rules: dict[str, list[str]] = field(default_factory=dict)


def _places(rules: Iterable[Mapping[str, Any]]) -> dict[int, list[tuple[int, str, str]]]:
    """Each matched place with its rule, by the bits an image base never moves."""
    out: dict[int, list[tuple[int, str, str]]] = {}
    for row in rules:
        for written in row.get("addresses") or []:
            try:
                value = int(str(written), 16)
            except ValueError:
                continue
            out.setdefault(value % _BASE_STEP, []).append((value, str(written), str(row["rule"])))
    return out


def _spoken_of(rules: Iterable[str], sentence: str) -> set[str]:
    """Of the rules that matched at a place ``sentence`` names, those it speaks of.

    The rules it shares a word with, or, where it speaks of a match and shares
    none, every one.
    """
    held = set(rules)
    said = set(_WORD.findall(sentence.lower())) - _COMMON_WORDS
    shared = {rule for rule in held if said & set(_WORD.findall(rule.lower()))}
    return shared or (held if _OF_A_MATCH.search(sentence) else set())


def statements_on(
    rules: Iterable[Mapping[str, Any]], isr_reports: Mapping[str, Any] | None
) -> list[Statement]:
    """The denying sentences of the claims in force that name one of ``rules`` or its places.

    ``rules`` are the pack's rule rows: ``rule`` and the ``addresses`` it matched at.
    """
    rows = [row for row in rules if str(row.get("rule") or "")]
    if not rows or not isr_reports:
        return []
    names = [str(row["rule"]) for row in rows]
    places = _places(rows)
    out: list[Statement] = []
    seen: set[str] = set()
    for claim in claims_in_force(isr_reports):
        for sentence in sentences_of(claim.claim):
            if sentence in seen or not states_a_negative(sentence):
                continue
            if _NOT_LOOKED_AT.search(sentence):
                continue
            named: dict[str, list[str]] = {name: [] for name in names_in(sentence, names)}
            stood = sorted(addresses_in(sentence))
            at_places = [
                (written, rule)
                for value in stood
                for held, written, rule in places.get(value % _BASE_STEP, ())
                if value >= held
            ]
            spoken = _spoken_of((rule for _, rule in at_places), sentence)
            for written, rule in at_places:
                if rule in spoken and written not in named.setdefault(rule, []):
                    named[rule].append(written)
            if named:
                seen.add(sentence)
                out.append(Statement(claim.label, sentence, len(stood), named))
    return out


def _shown(statements: list[Statement]) -> list[Statement]:
    """At most :data:`PER_RULE` statements a rule, in the order the claims stand."""
    # A sentence that names a place comes before one that names the rule alone.
    ranked = sorted(statements, key=lambda s: (s.places_named == 0, s.places_named))
    held: dict[str, int] = {}
    chosen: set[int] = set()
    for statement in ranked:
        if any(held.get(rule, 0) < PER_RULE for rule in statement.rules):
            chosen.add(id(statement))
            for rule in statement.rules:
                held[rule] = held.get(rule, 0) + 1
    return [statement for statement in statements if id(statement) in chosen]


def _line(statement: Statement) -> str:
    text = " ".join(statement.sentence.split())
    if len(text) > _SENTENCE_CHARS:
        text = f"{text[:_SENTENCE_CHARS].rstrip()} (cut)"
    named = "; ".join(
        quoted_value(rule) + (f" @ {' '.join(at)}" if at else "")
        for rule, at in statement.rules.items()
    )
    return f"- on {named}: {statement.label} wrote {quoted_value(text)}"


def statements_block(
    rules: Iterable[Mapping[str, Any]], isr_reports: Mapping[str, Any] | None, max_chars: int
) -> str:
    """The heading and the shown statements, ``""`` where no claim denies anything of a match.

    ``max_chars`` of 0 or less is no bound; the statements it leaves out are
    counted, with those past :data:`PER_RULE` for one rule.
    """
    statements = statements_on(rules, isr_reports)
    if not statements:
        return ""
    lines = [HEADING]
    # Room for the line that counts those left out.
    room = max_chars - len(HEADING) - 80
    for statement in _shown(statements):
        line = _line(statement)
        room -= len(line) + 1
        if max_chars > 0 and room < 0:
            break
        lines.append(line)
    left = len(statements) - (len(lines) - 1)
    if len(lines) == 1 and max_chars > 0 and max_chars < len(HEADING) + 80:
        return ""
    if left:
        lines.append(f"({left} more such sentence{'' if left == 1 else 's'} not shown)")
    return "\n".join(lines)
