"""What a report says of the rules that matched the sample: which of them it rests on.

A rule that matched found a pattern, of code, of text or of recorded events; it
does not say that the program does what the rule is called. The detection
section names a matched rule only where the report itself stands on it: a kept
finding or a sentence of the body states it without denying anything (one that
only repeats that the rule matched states nothing, ``reported_matches``), or a
published technique is one the rule's row asserts and no such sentence only
denies the rule. The other matched rules are counted,
and the table of the rule hits keeps every row. The rules, their technique ids
and the engine are read from the stored table of each rule kind
(``ledger_report.RULE_TABLES``), whichever tool filled it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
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
from malspark.reporting.models import MalwareReport
from malspark.reporting.reported_matches import concludes, only_reported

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
    """One engine's matched rules: those the report rests on, and how many others matched."""

    engine: str
    named: tuple[str, ...]
    others: int
    evidence_ids: tuple[str, ...]


def sentences_of(text: str) -> list[str]:
    """``text`` cut into its sentences, each without the space around it."""
    return [part.strip() for part in _SENTENCE_END_RE.split(text) if part.strip()]


def names_in(text: str, names: Iterable[str]) -> set[str]:
    """The rule names ``text`` writes whole, in any case; the longest where one holds another."""
    ordered = sorted({name for name in names if name}, key=lambda n: (-len(n), n))
    if not ordered or not text:
        return set()
    by_lower = {name.lower(): name for name in ordered}
    pattern = re.compile(
        r"(?<!\w)(?:" + "|".join(re.escape(name.lower()) for name in ordered) + r")(?!\w)"
    )
    return {by_lower[found.group(0)] for found in pattern.finditer(text.lower())}


def _finding_texts(report: MalwareReport) -> list[str]:
    """The kept findings' own words, as the findings table holds them."""
    texts: list[str] = []
    for section in report.sections:
        if section.key != "findings" or "Finding" not in section.columns:
            continue
        at = section.columns.index("Finding")
        texts.extend(str(row[at]) for row in section.rows if len(row) > at)
    return texts


def _stated_and_denied(
    report: MalwareReport, names: Iterable[str], engines: Iterable[str]
) -> tuple[set[str], set[str]]:
    """The rules a kept finding or the body states, and those it names only to deny something.

    The first are named in a sentence that denies nothing
    (``coverage.states_a_negative``) and does more than report the match of one
    of ``engines`` (``reported_matches.only_reported``), or that a
    sentence beside it may rest on.
    """
    wanted, tools = list(names), list(engines)
    findings, body = "\n".join(_finding_texts(report)), body_text(report)
    held = names_in(f"{findings}\n{body}", wanted)
    if not held:
        return set(), set()
    stated: set[str] = set()
    denied: set[str] = set()
    for text, a_list_reports in ((findings, False), (body, True)):
        for line in text.split("\n"):
            said = sentences_of(line)
            for sentence, before, after in zip(said, ["", *said], [*said[1:], ""], strict=False):
                named = names_in(sentence, held)
                if not named:
                    continue
                if states_a_negative(sentence):
                    denied |= named
                elif concludes(after):
                    stated |= named
                else:
                    stated |= named - only_reported(
                        sentence,
                        named,
                        tools,
                        a_list_reports=a_list_reports,
                        rules=wanted,
                        before="" if states_a_negative(before) else before,
                    )
    return stated, denied - stated


def _published(report: MalwareReport) -> set[str]:
    from malspark.reporting.composer_pro import published_techniques

    return set(published_techniques(report))


def _cell(row: Sequence[Any], at: int | None) -> str:
    return " ".join(str(row[at]).split()) if at is not None and len(row) > at else ""


def engine_matches(report: MalwareReport) -> list[EngineMatches]:
    """The matched rules of every engine whose rows the report's rule tables hold, in order."""
    titles = {section_key_of_kind(kind): table.title for kind, table in RULE_TABLES.items()}
    # One row a rule: its engine, its name and the techniques any of its rows asserts.
    rules: dict[tuple[str, str, str], set[str]] = {}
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
                key = (section.key, _cell(row, tool_at) or whole, name)
                asserted = rules.setdefault(key, set())
                asserted.update(
                    t for at in tagged for t in TECHNIQUE_WORD_RE.findall(_cell(row, at))
                )
    if not rules:
        return []
    stated, denied = _stated_and_denied(
        report, (name for _, _, name in rules), {engine for _, engine, _ in rules}
    )
    published = _published(report)
    out: list[EngineMatches] = []
    for table, engine in dict.fromkeys((table, engine) for table, engine, _ in rules):
        mine = {n: t for (at, tool, n), t in rules.items() if (at, tool) == (table, engine)}
        named = tuple(
            n
            for n, asserted in mine.items()
            if n in stated or (asserted & published and n not in denied)
        )
        out.append(EngineMatches(engine, named, len(mine) - len(named), ids[table]))
    return out


def matches_sentence(engine: str, names: Sequence[str], others: int, *, where: str) -> str:
    """The line of one engine; ``engine`` and ``names`` come as the surface prints them.

    ``where`` names the place that lists every matched rule, as the subject of
    "lists". The rules that are not named are counted and nothing more is said of
    them: a finding may rest on one in words this module does not read.
    """
    if not names:
        rules = "rule matched" if others == 1 else "rules matched"
        what = "it" if others == 1 else "them"
        return (
            f"{engine}: {others} {rules}, {'not' if others == 1 else 'none'} named here; "
            f"{where} lists {what}."
        )
    said = f"{engine}, matched rules a finding or a published technique names: {', '.join(names)}."
    if others:
        plural = "rule" if others == 1 else "rules"
        what = "it" if others == 1 else "them"
        said += (
            f" {others} further {plural} of this engine matched, "
            f"{'not' if others == 1 else 'none'} named here; {where} lists {what}."
        )
    return said
