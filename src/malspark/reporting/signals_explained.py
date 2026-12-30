"""What looked suspicious in a run, and what the run's own record says of each signal.

Two kinds of signal have a row in the table of a Benign report:

* a matched rule whose match, or whose technique, claims in force doubt or deny
  (``rule_match_standing``), by one claim's own sentences on it (:func:`excerpt`);
* a sandbox signature every hit of which the sandbox places outside the sample's process
  tree.

A row stands only on entries: of a rule, the ones its claim cites beyond the rule's own
answer; of a signature, the ones its table was read from. A row is what an analyst says, not
a ruling: where the claims do not deny the whole match without a reservation, another claim
holds one, or the row leaves a sentence of its claim out, the row carries why
(:attr:`Explained.open`), and the limitations name the rule again. A reservation is found by a
list of words (``_RESERVED``). A rule an analyst
holds right, or on which the claims disagree, has no row and is named
(:func:`rules_beside`); every other matched rule and signature is counted. So what speaks
against the verdict is named or counted in the report itself.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from malspark.reporting.models import ClaimInForceRow, MalwareReport, RuleStanding

# A claim of at most so many words is printed whole; of a longer one the sentences that speak
# of the rule, or hold a doubt after them, up to the second number of words.
WHOLE_WORDS = 60
EXCERPT_WORDS = 150

_LABEL = re.compile(r"(?P<claim>[^,()]+? claim \d+)(?: \((?P<places>at [^)]*)\))?")
_DISPUTED = "(disputed)"
_PLACE = re.compile(r"0x[0-9a-fA-F]+")
# An address as a sentence writes it, a routine named by its address too.
_WRITTEN = re.compile(r"(?:0x|(?<=[A-Za-z][._]))([0-9a-fA-F]{4,16})\b")
_QUOTED_NAME = re.compile(r'"([^"]+)"')
# Words with which a sentence doubts, turns, says that something was not looked at, or takes a
# denial back. A list ends somewhere: what it misses stands in the row, or the row says how many
# sentences of its claim and how many further claims on its rule it leaves out.
_RESERVED = re.compile(
    r"\b(?:may|might|could(?:n['\u2019]t)?|can(?:not|['\u2019]t)|possibl[ey]|perhaps|probabl[ey]|"
    r"likely|unlikely|presumably|apparently|seems?|"
    r"appears?(?!\s+(?:in|at|on|among|anywhere)\b)|suspect(?:ed|s)?|assum\w*|"
    r"provisional\w*|tentative\w*|doubt\w*|guess\w*|hypothes\w*|pending|inconclusive|"
    r"insufficient\w*|incomplete\w*|ambiguous|partly|partial\w*|but|however|yet|although|though|"
    r"still|nevertheless|nonetheless|except|unless|whether|withdr[ae]w\w*|retract\w*|"
    r"uncertain\w*|unsure|"
    r"un(?:explained|resolved|confirmed|verified|clear|known|read|proven|identified|determined|"
    r"checked|tested|examined|settled)|"
    r"(?:is|are|was|were|remains?|stays?|left)\s+(?:an?\s+)?open|"
    r"confidence\s+(?:is|was|stays|remains)\s+(?:capped|low|limited|moderate|medium)|"
    r"low\s+confidence|structural\s+only|needs?\s+(?:further|more|to\s+be)|"
    r"match\s+(?:is|was)\s+(?:right|real|genuine|correct)|"
    r"(?:I|we)\s+(?:am|are|do|did|have|had|was|were)(?:\s+not|n['\u2019]t)|"
    r"not\s+(?:an?\s+)?(?:full|complete|whole|sure|enough|conclusive|possible))\b"
    r"|(?:\b(?:not|never|nor)|n['\u2019]t)\s+(?:(?:been|be|yet|further|\w+ly)\s+)*"
    r"(?:read|checked|decompiled|disassembled|examined|inspected|traced|covered|opened|"
    r"explained|known|clear|certain|established|confirmed|verified|proven|resolved|determined|"
    r"shown|seen|analy[sz]ed|reviewed|followed|tested|settled|identified|excluded|"
    r"ruled\s+out)\b|\?",
    re.IGNORECASE,
)

# How a sentence opens that goes on about what the one before it speaks of.
_GOES_ON = re.compile(
    r"\W*(?:it|its|this|that|these|those|they|there|"
    r"the\s+(?:code|routine|function|match|hit|rule|label|same))\b",
    re.IGNORECASE,
)

# Why a row leaves its rule open.
RESERVED = "a claim on it holds a doubt or a reservation"
SHORTENED = "its row prints the claim in part"
TECHNIQUE_ONLY = "its technique is denied, not the match"
OTHERS_RESERVED = "another claim on it holds a doubt or a reservation"


def denied_in_part(places: int) -> str:
    """Why a rule stays open whose denials do not name every place it matched at."""
    return f"denied at some of its {places} places"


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
    # Why the rule is not cleared by what the claims say; empty where they deny it whole.
    open: tuple[str, ...] = ()


@dataclass(frozen=True)
class Excerpt:
    """The sentences of a claim a row prints."""

    text: str
    # How many of its sentences the row leaves out.
    left: int = 0
    # Whether a sentence on the rule, or one after it, doubts or takes something back.
    reserved: bool = False


@dataclass(frozen=True)
class RulesBeside:
    """The matched rules of one engine that have no row of the table: those named for what
    stands behind them, and the count of the others."""

    engine: str
    # Held right by an analyst; each with whether a claim denies its technique.
    right: tuple[tuple[str, bool], ...] = ()
    disputed: tuple[str, ...] = ()
    # Those the report rests on otherwise (``rule_matches_said``), and whether by name only.
    rested: tuple[str, ...] = ()
    by_name: bool = False
    others: int = 0
    # Whether its rules were read by their answer's shape, which has a table of its own.
    by_shape: bool = False
    # Of how many of the others no agent opened the code.
    unopened: int = 0


@dataclass(frozen=True)
class SignatureLeft:
    """A signature without a row: its name, its hits' side of the sample's process tree
    (``None``: not stated) and the highest severity the sandbox gave it."""

    name: str
    in_tree: bool | None
    severity: int | None


def _claims_of(report: MalwareReport) -> dict[str, ClaimInForceRow]:
    return {f"{row.agent} claim {row.claim_number}": row for row in report.claims_in_force}


def _denials_disputed(row: RuleStanding) -> bool:
    return any(said.endswith(_DISPUTED) for said in (row.denied_by, row.technique_denied_by))


def _disagreed(row: RuleStanding) -> bool:
    """Whether one claim denies what another holds of the match."""
    return _denials_disputed(row) or bool(row.supported_by and row.denied_by)


def _addresses(text: str) -> set[int]:
    return {int(found, 16) for found in _PLACE.findall(text)}


def _names_a_place(sentence: str, places: set[int]) -> bool:
    """Whether ``sentence`` names one of ``places``, as itself or from an image base, which
    is a multiple of 64 KiB."""
    return any(
        value == place or (value > place and (value - place) % 0x10000 == 0)
        for value in (int(found, 16) for found in _WRITTEN.findall(sentence))
        for place in places
    )


def _names_a_technique(sentence: str, techniques: Sequence[str]) -> bool:
    """Whether ``sentence`` names one of ``techniques``, its parent or a sub-technique of it."""
    from malspark.analysis.technique_ids import TECHNIQUE_WORD_RE

    return any(
        named == own or named.startswith(f"{own}.") or own.startswith(f"{named}.")
        for named in (found.upper() for found in TECHNIQUE_WORD_RE.findall(sentence))
        for own in techniques
    )


def excerpt(claim: str, row: RuleStanding, places: str = "") -> Excerpt | None:
    """What ``claim`` says of ``row``'s rule, ``None`` where no sentence of it names the rule,
    a technique of it or a place of it (``places``: those its label states).

    A short claim whole. Of a longer one every sentence that names one of these, every later
    one that holds a doubt or turns, and those that go on from one of them; in that order,
    up to :data:`EXCERPT_WORDS` words. A gap is marked, and what is left out counted.
    """
    from malspark.reporting.rule_matches_said import names_in, sentences_of

    said = sentences_of(" ".join(claim.split()))
    names = [row.rule, *_QUOTED_NAME.findall(row.where)]
    own = _addresses(f"{row.where} {places}")
    on = [
        at
        for at, sentence in enumerate(said)
        if names_in(sentence, names)
        or _names_a_place(sentence, own)
        or _names_a_technique(sentence, row.techniques)
    ]
    if not on:
        return None
    turned = [at for at in range(on[0], len(said)) if _RESERVED.search(said[at])]
    if len(" ".join(said).split()) <= WHOLE_WORDS:
        reserved = any(_RESERVED.search(sentence) for sentence in said)
        return Excerpt(" ".join(said), reserved=reserved)
    after: list[int] = []
    spoken = {*on, *turned}
    for at in range(on[0] + 1, len(said)):
        if at - 1 in spoken and _GOES_ON.match(said[at]):
            spoken.add(at)
            after.append(at)
    shown: set[int] = set()
    words = 0
    for at in dict.fromkeys([*on, *turned, *after]):
        count = len(said[at].split())
        if shown and words + count > EXCERPT_WORDS:
            continue
        shown.add(at)
        words += count
    parts: list[str] = []
    before = -1
    for at in sorted(shown):
        parts.extend(["…"] if at != before + 1 else [])
        parts.append(said[at])
        before = at
    parts.extend(["…"] if before != len(said) - 1 else [])
    return Excerpt(" ".join(parts), len(said) - len(shown), bool(turned))


# A claim as the report prints it, and how many of its sentences that leaves out.
Printed = Callable[[str], tuple[str, int]]


def _as_written(claim: str) -> tuple[str, int]:
    return claim, 0


def _place_of(row: RuleStanding, part: str) -> str:
    """Where the match stands that a claim speaks of, ``""`` where nothing states it."""
    beside = "in another file than the sample" if row.elsewhere else ""
    if row.elsewhere and not row.places:
        return f"{beside}, {part}" if part else beside
    where = f"{part}, of its {row.places} places" if part and row.places > 1 else part or row.where
    if not where and row.in_data:
        where = "in data, no code"
    return f"{where}; also {beside}" if where and beside else where or beside


def _rule_signal(
    row: RuleStanding,
    claims: Mapping[str, ClaimInForceRow],
    indexed: set[str],
    printed: Printed,
) -> Explained | None:
    """The row of one rule: of the claims that doubt or deny it, the one that read its code
    first, and why what all of them say leaves the rule open."""
    from malspark.schemas.evidence import entry_ids_in

    own = {entry.lower() for entry in row.entries}
    opened = {entry.lower() for entry in row.opened_in}
    found: list[tuple[tuple[int, int, int], str, Excerpt, tuple[str, ...]]] = []
    reasons: dict[str, None] = {}
    whole = False
    named: set[int] = set()
    # Every claim in force on the rule: one that can be no row may still hold a doubt.
    on_it = {label for label in row.named_by if label in claims}
    for of_technique, denied in enumerate((row.denied_by, row.technique_denied_by)):
        for label in _LABEL.finditer(denied):
            claim = claims.get(label.group("claim").strip())
            if claim is None:
                continue
            on_it.add(label.group("claim").strip())
            part = label.group("places") or ""
            # As the claim is stored: what the report does not print may be the doubt.
            stored = excerpt(claim.claim, row, part)
            if stored is not None and stored.reserved:
                reasons[RESERVED] = None
            entries = tuple(
                sorted(
                    {e.lower() for e in entry_ids_in(f"{claim.claim}\n{claim.evidence_ref}")}
                    & indexed
                )
            )
            text, dropped = printed(claim.claim)
            said = excerpt(text, row, part)
            if said is None or not set(entries) - own:
                continue
            if not of_technique:
                whole = whole or not part
                named |= _addresses(part)
            rank = (0 if opened & set(entries) else 1, of_technique, 1 if part else 0)
            found.append((rank, part, Excerpt(said.text, said.left + dropped), entries))
    if not found:
        return None
    _rank, part, said, entries = min(found, key=lambda one: one[0])
    if said.left:
        # A sentence left out may hold a doubt in words no list has.
        reasons[SHORTENED] = None
    others = (excerpt(claims[label].claim, row) for label in row.named_by if label in claims)
    if RESERVED not in reasons and any(other and other.reserved for other in others):
        reasons[OTHERS_RESERVED] = None
    if not whole and not named:
        reasons[TECHNIQUE_ONLY] = None
    elif not whole and len(named) < row.places:
        reasons[denied_in_part(row.places)] = None
    left = []
    if said.left:
        left.append(f"{said.left} sentence{'' if said.left == 1 else 's'} left out")
    if further := len(on_it) - 1:
        left.append(f"{further} further claim{'' if further == 1 else 's'} on this rule")
    return Explained(
        names=(row.rule,),
        entries=entries,
        engine=row.tool,
        techniques=tuple(row.techniques),
        place=_place_of(row, part),
        finding=f"{said.text} ({'; '.join(left)})" if left else said.text,
        open=tuple(reasons),
    )


def rule_signals(report: MalwareReport, printed: Printed = _as_written) -> list[Explained]:
    """Each matched rule the claims in force doubt or deny and none holds right, by what one
    of them says of it; ``printed`` gives a claim as the report prints it."""
    claims = _claims_of(report)
    indexed = {entry.id.lower() for entry in report.evidence_index}
    out = []
    for row in report.rule_standings:
        denied = row.denied_by or row.technique_denied_by
        if denied and not row.supported_by and not _denials_disputed(row):
            signal = _rule_signal(row, claims, indexed, printed)
            if signal is not None:
                out.append(signal)
    return out


def _signatures(report: MalwareReport) -> dict[str, tuple[bool | None, int | None, set[str]]]:
    """Per name of a signature the side all its hits state together, the highest severity
    among them and the detonations they were in: a table names a signature by its name."""
    from malspark.reporting.dedupe import side_of_hits
    from malspark.reporting.ledger_projection import FIRST_DETONATION, marks_of

    dynamic = report.dynamic
    hits: dict[str, list[Any]] = {}
    for signature in dynamic.sandbox_signatures if dynamic is not None else ():
        hits.setdefault(signature.name, []).append(signature)
    out = {}
    for name, of_it in hits.items():
        seen = {mark.detonation for hit in of_it for mark in marks_of(hit)}
        seen |= {FIRST_DETONATION for hit in of_it if not marks_of(hit)}
        given = [hit.severity for hit in of_it if hit.severity is not None]
        out[name] = (side_of_hits(of_it), max(given, default=None), seen)
    return out


def signature_signals(report: MalwareReport) -> list[Explained]:
    """The signatures every hit of which lies outside the sample's process tree, one row for
    each detonation whose table names its entries."""
    from malspark.reporting.further_detonations import entries_of
    from malspark.reporting.ledger_projection import FIRST_DETONATION

    kind = "sandbox_signatures"
    outside: dict[str, list[str]] = {}
    for signature, (side, _severity, detonations) in _signatures(report).items():
        if side is False:
            for name in detonations:
                outside.setdefault(name, []).append(signature)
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


def signatures_left(report: MalwareReport, explained: Iterable[Explained]) -> list[SignatureLeft]:
    """The signatures no row of ``explained`` holds, each once: those of the sample's process
    tree first, then those of no stated side, the more severe before the less."""
    held = {(row.detonation, name) for row in explained if row.detonation for name in row.names}
    left = [
        SignatureLeft(name, side, severity)
        for name, (side, severity, detonations) in _signatures(report).items()
        if any((detonation, name) not in held for detonation in detonations)
    ]
    order = {True: 0, None: 1, False: 2}
    return sorted(left, key=lambda s: (order[s.in_tree], -(s.severity or 0)))


def rules_beside(
    report: MalwareReport, explained: Iterable[tuple[str, str]] = ()
) -> list[RulesBeside]:
    """The matched rules not among ``explained`` (engine and rule), for each engine."""
    from malspark.reporting.rule_matches_said import engine_matches

    told = set(explained)
    standing: dict[str, list[RuleStanding]] = {}
    for row in report.rule_standings:
        standing.setdefault(row.tool, []).append(row)
    matched: dict[str, tuple[int, tuple[str, ...], bool]] = {}
    shaped: set[str] = set()
    for engine in engine_matches(report):
        count, rested, by_name = matched.get(engine.engine, (0, (), False))
        matched[engine.engine] = (
            count + len(engine.named) + engine.others,
            (*rested, *engine.named),
            by_name or engine.by_name,
        )
    # An engine no table of its own kind holds: its rules are known by their standings.
    for tool, rows in standing.items():
        if tool not in matched:
            matched[tool] = (len(rows), (), False)
            shaped.add(tool)
    out = []
    for name, (count, rested, by_name) in matched.items():
        rows = standing.get(name, [])
        disputed = tuple(dict.fromkeys(row.rule for row in rows if _disagreed(row)))
        right = tuple(
            dict.fromkeys(
                (row.rule, bool(row.technique_denied_by))
                for row in rows
                if row.supported_by and row.rule not in disputed
            )
        )
        named = {*disputed, *(rule for rule, _denied in right)}
        rest = tuple(rule for rule in dict.fromkeys(rested) if rule not in named)
        named.update(rest, (row.rule for row in rows if (name, row.rule) in told))
        others = [row for row in rows if row.rule not in named]
        beside = RulesBeside(
            name,
            right,
            disputed,
            rest,
            by_name,
            max(0, count - len(named)),
            name in shaped,
            sum(1 for row in others if row.places and not (row.opened or row.not_known)),
        )
        if right or disputed or rest or beside.others:
            out.append(beside)
    return out


def questioned(report: MalwareReport) -> tuple[int, int]:
    """How many matched rules an analyst holds right, and on how many the claims disagree."""
    disputed = sum(1 for row in report.rule_standings if _disagreed(row))
    held = sum(1 for row in report.rule_standings if row.supported_by and not _disagreed(row))
    return held, disputed
