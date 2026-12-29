"""What a report says of the rules that matched the sample: which of them it rests on.

A rule that matched found a pattern, of code, of text or of recorded events; it
does not say that the program does what the rule is called. The detection
section names a matched rule only where something beyond the match stands
behind it, as its standing says (``rule_match_standing``): a claim in force says
that the match is right and cites the code it matched in; or a published
technique the rule's row asserts rests on an entry of the rule and on another
that is no rule's answer, and a statement of its row names the rule or holds a
text the rule matched (one answer holds many rules, so its entry alone does not
say which). A rule whose match or
technique a claim in force denies is never named. The other matched rules are
counted, with how many matched in code no agent opened, and the table of the
rule hits keeps every row. The rules and the engine are read from the stored table of each rule kind
(``ledger_report.RULE_TABLES``), whichever tool filled it.

A report stored without standings does not say what stands behind a rule. It
names the rules a kept finding or the body names in a sentence that denies
nothing, and those a published technique is asserted by that no such sentence
only denies.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from malspark.analysis.coverage import states_a_negative
from malspark.analysis.technique_ids import TECHNIQUE_WORD_RE
from malspark.reporting.claim_coverage import body_text
from malspark.reporting.ledger_report import (
    RULE_TABLES,
    TOOL_COLUMN,
    rule_table_tools,
    section_key_of_kind,
)
from malspark.reporting.models import CapabilityCell, MalwareReport, RuleStanding, TTPMapping
from malspark.reporting.rule_match_standing import standing_of, standings_of
from malspark.reporting.technique_evidence import technique_evidence_ids

# Said once above the lines of a detection section that lists matched rules.
WHAT_A_MATCH_IS = (
    "A rule match says that a pattern was found in the file or in the recorded events, "
    "not that the program does what the rule is called."
)

# A sentence ends at its mark before white space, or at a line break. A rule's
# name may hold a dot, never one before white space.
_SENTENCE_END_RE = re.compile(r"(?<=[.!?;])\s+|\n+")


@dataclass(frozen=True)
class EngineMatches:
    """One engine's matched rules: those the report rests on, how many others matched, and
    of how many of these no agent opened the code they matched in."""

    engine: str
    named: tuple[str, ...]
    others: int
    evidence_ids: tuple[str, ...]
    unopened: int = 0
    # Whether the report was stored without what the run says of its rules.
    by_name: bool = False


def sentences_of(text: str) -> list[str]:
    """``text`` cut into its sentences, each without the space around it."""
    return [part.strip() for part in _SENTENCE_END_RE.split(text) if part.strip()]


def names_in(text: str, names: Iterable[str]) -> set[str]:
    """The rule names ``text`` writes whole, in any case; the longest where one holds another."""
    wanted = frozenset(names)
    if not wanted or not text:
        return set()
    by_lower, pattern = _reader_of(wanted)
    if pattern is None:
        return set()
    return {by_lower[found.group(0)] for found in pattern.finditer(text.lower())}


@lru_cache(maxsize=16)
def _reader_of(names: frozenset[str]) -> tuple[Mapping[str, str], re.Pattern[str] | None]:
    """The names by their lower case, and the pattern that finds one of them."""
    ordered = sorted((name for name in names if name), key=lambda n: (-len(n), n))
    if not ordered:
        return {}, None
    by_lower = {name.lower(): name for name in ordered}
    pattern = r"(?<!\w)(?:" + "|".join(re.escape(name.lower()) for name in ordered) + r")(?!\w)"
    return by_lower, re.compile(pattern)


def _finding_texts(report: MalwareReport) -> list[str]:
    """The kept findings' own words, as the findings table holds them."""
    texts: list[str] = []
    for section in report.sections:
        if section.key != "findings" or "Finding" not in section.columns:
            continue
        at = section.columns.index("Finding")
        texts.extend(str(row[at]) for row in section.rows if len(row) > at)
    return texts


def _stated_and_denied(report: MalwareReport, names: Iterable[str]) -> tuple[set[str], set[str]]:
    """The rules a kept finding or the body names, and those it names only to deny something.

    The first are named in a sentence that denies nothing
    (``coverage.states_a_negative``).
    """
    wanted = list(names)
    said = "\n".join([*_finding_texts(report), body_text(report)])
    held = names_in(said, wanted)
    if not held:
        return set(), set()
    stated = {
        name
        for sentence in sentences_of(said)
        for name in names_in(sentence, held)
        if not states_a_negative(sentence)
    }
    return stated, held - stated


def _named_by_name(
    report: MalwareReport, rules: Mapping[tuple[str, str], Mapping[str, set[str]]]
) -> set[tuple[str, str, str]]:
    """The table, engine and name of each rule a report without standings names."""
    from malspark.reporting.composer_pro import published_techniques

    stated, denied = _stated_and_denied(report, (n for names in rules.values() for n in names))
    published = set(published_techniques(report))
    return {
        (*key, name)
        for key, names in rules.items()
        for name, asserted in names.items()
        if name in stated or (asserted & published and name not in denied)
    }


def texts_stated(report: MalwareReport, row: RuleStanding) -> list[str]:
    """The texts ``row``'s rule matched that a statement behind a published technique of it
    holds."""
    from malspark.reporting.composer_pro import published_techniques

    if not row.texts:
        return []
    published = published_techniques(report)
    said = "\n".join(t for tid in row.techniques if tid in published for t in published[tid][1])
    held = names_in(said, row.texts)
    return [text for text in row.texts if text in held]


def _rests_on(report: MalwareReport) -> dict[tuple[str, str], set[str]]:
    """Per published technique and rule its statements name or hold a matched text of, the
    entries behind the technique (``technique_evidence_ids``)."""
    from malspark.reporting.composer_pro import published_techniques

    published = published_techniques(report)
    rules = {row.rule for row in report.rule_standings}
    named = {
        tid: names_in("\n".join(statements), rules) for tid, (_, statements, _) in published.items()
    }
    for standing in report.rule_standings if published else ():
        for tid in standing.techniques if standing.texts else ():
            if tid in published and names_in("\n".join(published[tid][1]), standing.texts):
                named[tid].add(standing.rule)
    out: dict[tuple[str, str], set[str]] = {}
    rows: list[CapabilityCell | TTPMapping] = [*report.capability_matrix, *report.ttp_mappings]
    for row in rows:
        if row.technique_id in published:
            found = technique_evidence_ids(row) or []
            for rule in named[row.technique_id]:
                out.setdefault((row.technique_id, rule), set()).update(e.lower() for e in found)
    return out


def _rested_on(
    row: RuleStanding | None, rests: Mapping[tuple[str, str], set[str]], answers: set[str]
) -> bool:
    """Whether the report rests on a rule beyond its match (module docstring).

    ``answers`` are the entries of every rule answer of the run: the ones that show a
    match and nothing else.
    """
    if row is None or row.denied_by or row.technique_denied_by:
        return False
    mine = {entry.lower() for entry in row.entries}
    return bool(row.supported_by) or any(
        not mine.isdisjoint(behind) and not behind <= answers
        for behind in (rests.get((tid, row.rule), set()) for tid in row.techniques)
    )


def _cell(row: Sequence[Any], at: int | None) -> str:
    return " ".join(str(row[at]).split()) if at is not None and len(row) > at else ""


def engine_matches(report: MalwareReport) -> list[EngineMatches]:
    """The matched rules of every engine whose rows the report's rule tables hold, in order."""
    titles = {section_key_of_kind(kind): table.title for kind, table in RULE_TABLES.items()}
    # One row a rule: its table, its engine, its name and the techniques any of its rows asserts.
    rules: dict[tuple[str, str], dict[str, set[str]]] = {}
    ids: dict[str, tuple[str, ...]] = {}
    for section in report.sections:
        if section.key not in titles:
            continue
        columns = section.columns
        name_at = columns.index("Rule") if "Rule" in columns else 0
        tool_at = columns.index(TOOL_COLUMN) if TOOL_COLUMN in columns else None
        tagged = [columns.index(c) for c in ("ATT&CK", "Technique") if c in columns]
        tools = rule_table_tools(section, titles[section.key])
        whole = tools[0] if len(tools) == 1 else str(section.title)
        ids[section.key] = tuple(section.evidence_ids)
        for row in section.rows:
            name = _cell(row, name_at)
            if name:
                engine = _cell(row, tool_at) or whole
                asserted = rules.setdefault((section.key, engine), {}).setdefault(name, set())
                asserted.update(
                    t for at in tagged for t in TECHNIQUE_WORD_RE.findall(_cell(row, at))
                )
    if not rules:
        return []
    if not report.rule_standings:
        by_name = _named_by_name(report, rules)
        named_of = {
            key: tuple(name for name in names if (*key, name) in by_name)
            for key, names in rules.items()
        }
        return [
            EngineMatches(
                key[1], named_of[key], len(names) - len(named_of[key]), ids[key[0]], by_name=True
            )
            for key, names in rules.items()
        ]
    held, rests = standings_of(report), _rests_on(report)
    answers = {entry.lower() for row in report.rule_standings for entry in row.entries}
    out: list[EngineMatches] = []
    for (table, engine), names in rules.items():
        stands = {name: standing_of(held, table, name, engine) for name in names}
        named = tuple(n for n, row in stands.items() if _rested_on(row, rests, answers))
        unopened = sum(
            1
            for name, row in stands.items()
            if name not in named and row and row.places and not (row.opened or row.not_known)
        )
        out.append(EngineMatches(engine, named, len(names) - len(named), ids[table], unopened))
    return out


def matches_sentence(
    engine: str,
    names: Sequence[str],
    others: int,
    unopened: int = 0,
    *,
    where: str,
    by_name: bool = False,
) -> str:
    """The line of one engine; ``engine`` and ``names`` come as the surface prints them.

    ``where`` names the place that lists every matched rule, as the subject of
    "lists". The rules that are not named are counted, and of these the ``unopened``
    whose code no agent opened; nothing more is said of them. ``by_name``: of a report
    stored without standings.
    """
    what = "it" if others == 1 else "them"
    looked = ""
    if unopened:
        code = "the code it matched in" if others == 1 else "the code that"
        looked = f"; no agent opened {code}" + (
            "" if others == 1 else f" {unopened} of them matched in"
        )
    left = f"{'not' if others == 1 else 'none'} named here{looked}; {where} lists {what}."
    if not names:
        return f"{engine}: {others} {'rule' if others == 1 else 'rules'} matched, {left}"
    which = (
        "a finding or a published technique names"
        if by_name
        else "the report rests on beyond the match"
    )
    said = f"{engine}, matched rules {which}: {', '.join(names)}."
    if others:
        plural = "rule" if others == 1 else "rules"
        said += f" {others} further {plural} of this engine matched, {left}"
    return said
