"""What looked suspicious in a run and what it is, read from what the run holds.

Two kinds of signal are explained by the record itself:

* a matched rule whose match, or whose technique, a claim in force denies
  (``rule_match_standing``), by that claim's own words;
* a sandbox signature every hit of which the sandbox places outside the sample's process
  tree.

A row stands only on entries: of a rule, the ones its claim cites beyond the rule's own
answer; of a signature, the ones its table was read from. A match the claims disagree on is
not explained. What no row explains is counted (:func:`unexplained`), so the count and the
rows together are every matched rule and every signature of the run.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from malspark.reporting.models import ClaimInForceRow, MalwareReport, RuleStanding

# The most words of a claim a row prints, whole sentences only; a first sentence longer than
# that is printed whole.
FINDING_WORDS = 60

_LABEL = re.compile(r"(?P<claim>[^,()]+? claim \d+)(?: \((?P<places>at [^)]*)\))?")
_DISPUTED = "(disputed)"
_PLACE = re.compile(r"0x[0-9a-fA-F]+")


@dataclass(frozen=True)
class Explained:
    """One signal: its rules' engine and name or its signatures' names, where it stands, the
    finding (a claim's words, or ``""`` for a signature) and the entries it rests on."""

    names: tuple[str, ...]
    entries: tuple[str, ...]
    engine: str = ""
    techniques: tuple[str, ...] = ()
    place: str = ""
    finding: str = ""
    # The detonation of a signature's hits, ``""`` for a rule.
    detonation: str = ""


@dataclass(frozen=True)
class Unexplained:
    """The matched rules no row explains, of one engine."""

    engine: str
    rules: int
    # Of how many of them no agent opened the code, and on how many the claims disagree.
    unopened: int
    disputed: int


def _claims_of(report: MalwareReport) -> dict[str, ClaimInForceRow]:
    return {f"{row.agent} claim {row.claim_number}": row for row in report.claims_in_force}


def _disputed(row: RuleStanding) -> bool:
    return bool(row.supported_by) or any(
        said.endswith(_DISPUTED) for said in (row.denied_by, row.technique_denied_by)
    )


def _window(claim: str, rule: str, places: Iterable[str]) -> str:
    """The claim whole where it is short, else its sentences from the first that speaks of
    ``rule`` or of a place of it, up to :data:`FINDING_WORDS` words."""
    from malspark.reporting.rule_matches_said import names_in, sentences_of

    text = " ".join(claim.split())
    if len(text.split()) <= FINDING_WORDS:
        return text
    said = sentences_of(text)
    wanted = {place.lower() for place in places}
    first = next(
        (
            at
            for at, sentence in enumerate(said)
            if names_in(sentence, [rule])
            or wanted & {found.lower() for found in _PLACE.findall(sentence)}
        ),
        0,
    )
    out = said[first : first + 1]
    for sentence in said[first + 1 :]:
        if len(" ".join([*out, sentence]).split()) > FINDING_WORDS:
            break
        out.append(sentence)
    return " ".join(out)


def _rule_candidates(
    row: RuleStanding, claims: Mapping[str, ClaimInForceRow], indexed: set[str]
) -> list[Explained]:
    """What each claim that denies ``row`` says of it, the one that read its code first."""
    from malspark.schemas.evidence import entry_ids_in

    own = {entry.lower() for entry in row.entries}
    opened = {entry.lower() for entry in row.opened_in}
    found: list[tuple[tuple[int, int], Explained]] = []
    for said in (row.denied_by, row.technique_denied_by):
        for label in _LABEL.finditer(said):
            claim = claims.get(label.group("claim").strip())
            if claim is None:
                continue
            cited = entry_ids_in(f"{claim.claim}\n{claim.evidence_ref}")
            entries = sorted({entry.lower() for entry in cited} & indexed)
            if not set(entries) - own:
                continue
            part = label.group("places") or ""
            place = f"{part}, of its {row.places} places" if part else row.where
            if not place and row.in_data:
                place = "in data, no code"
            found.append(
                (
                    (0 if opened & set(entries) else 1, 1 if part else 0),
                    Explained(
                        names=(row.rule,),
                        entries=tuple(entries),
                        engine=row.tool,
                        techniques=tuple(row.techniques),
                        place=place,
                        finding=_window(claim.claim, row.rule, _PLACE.findall(row.where)),
                    ),
                )
            )
    return [explained for _rank, explained in sorted(found, key=lambda one: one[0])]


def rule_signals(report: MalwareReport) -> list[list[Explained]]:
    """Each matched rule the claims in force explain, with what each claim says of it."""
    claims = _claims_of(report)
    indexed = {entry.id.lower() for entry in report.evidence_index}
    out = []
    for row in report.rule_standings:
        if (row.denied_by or row.technique_denied_by) and not _disputed(row):
            candidates = _rule_candidates(row, claims, indexed)
            if candidates:
                out.append(candidates)
    return out


def _signatures_by_side(report: MalwareReport) -> list[tuple[Any, bool | None, tuple[str, ...]]]:
    """Each signature the report prints, the side its hits state together and the detonations
    they were in."""
    from malspark.reporting.dedupe import (
        printed_signatures,
        side_of_hits,
        signature_identity_without_processes,
    )
    from malspark.reporting.ledger_projection import FIRST_DETONATION, marks_of

    dynamic = report.dynamic
    signatures = list(dynamic.sandbox_signatures) if dynamic is not None else []
    hits: dict[tuple[Any, ...], list[Any]] = {}
    for signature in signatures:
        hits.setdefault(signature_identity_without_processes(signature), []).append(signature)
    out = []
    for signature in printed_signatures(signatures):
        of_it = hits[signature_identity_without_processes(signature)]
        names = {mark.detonation for hit in of_it for mark in marks_of(hit)}
        names |= {FIRST_DETONATION for hit in of_it if not marks_of(hit)}
        out.append((signature, side_of_hits(of_it), tuple(sorted(names))))
    return out


def signature_signals(report: MalwareReport) -> list[Explained]:
    """The signatures every hit of which lies outside the sample's process tree, one row for
    each detonation whose table names its entries."""
    from malspark.reporting.further_detonations import entries_of
    from malspark.reporting.ledger_projection import FIRST_DETONATION

    kind = "sandbox_signatures"
    outside: dict[str, dict[str, None]] = {}
    for signature, side, detonations in _signatures_by_side(report):
        if side is False:
            for name in detonations:
                outside.setdefault(name, {})[signature.name] = None
    out = []
    for name, names in sorted(outside.items()):
        entries = (
            [i for section in report.sections if section.key == kind for i in section.evidence_ids]
            if name == FIRST_DETONATION
            else entries_of(report, kind, name)
        )
        if entries:
            out.append(Explained(tuple(names), tuple(dict.fromkeys(entries)), detonation=name))
    return out


def signatures_left(report: MalwareReport, explained: Sequence[Explained]) -> list[str]:
    """The names of the signatures no row of ``explained`` holds, each once."""
    held = {(row.detonation, name) for row in explained if row.detonation for name in row.names}
    return list(
        dict.fromkeys(
            signature.name
            for signature, _side, detonations in _signatures_by_side(report)
            if any((detonation, signature.name) not in held for detonation in detonations)
        )
    )


def unexplained(report: MalwareReport, explained: Iterable[tuple[str, str]]) -> list[Unexplained]:
    """The matched rules not among ``explained`` (engine and rule), counted for each engine."""
    from malspark.reporting.rule_matches_said import engine_matches

    told = set(explained)
    standing: dict[str, dict[str, RuleStanding]] = {}
    for row in report.rule_standings:
        standing.setdefault(row.tool, {})[row.rule] = row
    out = []
    for engine in engine_matches(report):
        rows = standing.get(engine.engine, {})
        named = {rule for rule in rows if (engine.engine, rule) in told}
        left = len(engine.named) + engine.others - len(named)
        if left <= 0:
            continue
        rest = [row for rule, row in rows.items() if rule not in named]
        out.append(
            Unexplained(
                engine.engine,
                left,
                sum(1 for r in rest if r.places and not (r.opened or r.not_known)),
                sum(1 for r in rest if (r.denied_by or r.technique_denied_by) and _disputed(r)),
            )
        )
    return out
