"""The analyst claims in force, and which of them the report's body does not name the code of.

The report models write the body from bundles that carry the analysts' claims,
and a claim they leave out, or a clause of one, is otherwise gone without a
trace. After the body is composed the report keeps every claim in force
(:func:`record_claims`) and the evidence bundle prints each whole. This check
reads the body once, claim by claim, and the list says of every claim whose
code the body does not name which names it lacks. Nothing is decided about the claim; what the
check states is a fact about the two texts: the body never names these.

The rule, stated in the report beside the list:

* **Cited.** A claim the body names by its label (``claim_label``: the analyst
  and the claim's number in its answer in force), the label every report
  model's input shows the claim under, is not listed.
* **Code locations and API names.** Otherwise a claim is listed when the body
  does not name one or more of its code locations — a decompiler's own name
  for a function, a label or a datum, of four hex digits or more, after a
  prefix every enabled source declares before an address
  (``auto_name_prefixes`` and ``data_label_prefixes``: ``FUN_``, ``fcn.``,
  ``DAT_``) or one the platform has always read
  (``core.undeclared_tools.DEFAULT_AUTO_NAME_PREFIXES`` and
  ``DEFAULT_DATA_LABEL_PREFIXES``), in either case and with its own
  separator — or its
  API-style names (a word of six characters or more with lower case and two or
  more capitals: ``GetAdaptersInfo``), whatever share of them the body does
  name. Each row lists the names the body lacks, as the claim wrote them. A
  bare ``0x`` value in a claim is not one of them: it is as often a flag, a size
  or a machine type as a place. In the body every ``0x`` value and function
  name is read as a place, so a body that writes ``0x68e8`` names
  ``FUN_0x68e8``. Two places are one when their values are equal, or when the
  longer is the shorter plus an image base: a difference of 1 MiB or more
  that is a whole number of 64 KiB and leaves the longer with more digits
  (``FUN_1400068e8`` and ``0x68e8``). No other shared ending makes two one.
* **Words.** A claim that names no code location and no API-style name is
  listed when the body carries half or fewer of its words of five letters or
  more; its row says how many.

What counts as the body is what the report models wrote: the summary, the key
findings, the capability narrative, the recommendations, the background, the
technical analysis and the C2 channels. The ATT&CK table quotes each claim's
own words and is not a discussion of it.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from malspark.reporting.models import (
    ClaimInForceRow,
    ClaimNotDiscussed,
    MalwareReport,
    QuotedLineRow,
)
from malspark.schemas.isr_models import carried_beside_number, objections_name

# The report fields the report models write, in the order a reader meets them.
BODY_FIELDS = (
    "executive_summary",
    "key_findings",
    "capabilities_narrative",
    "defensive_recommendations",
    "intro_background",
    "technical_analysis",
    "c2_channels",
)

# The sentence the report prints above the list: the rule, as applied.
COVERAGE_RULE = (
    "A claim in force is listed here when the body does not name it by its label and does "
    "not name one or more of its code locations (function names of four hex digits or "
    "more) or API-style names; each row lists the names the body lacks. A claim "
    "that names none of these is listed when the body carries half or fewer of its words of "
    "five letters or more."
)

# The same rule, as the list of every claim in force states it.
DISCUSSED_RULE = (
    "A claim counts as not discussed when the body does not name it by its label and does "
    "not name one or more of its code locations (function names of four hex digits or "
    "more) or API-style names; its row then gives the names the body lacks. A claim "
    "that names none of these counts as not discussed when the body carries half or fewer "
    "of its words of five letters or more."
)

# Code locations: a function, label or datum name, or an address, by its
# hexadecimal digits (:func:`_address_re`).
_IDENTIFIER_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{5,}\b")
_WORD_RE = re.compile(r"\b[A-Za-z]{5,}\b")
# An image base is a whole number of 64 KiB, and a linker's default one is far
# above an image's own offsets: 0x400000 for an x86 program, 0x10000000 for a
# DLL, 0x140000000 on x64. A difference of less than 1 MiB is read as two places.
_IMAGE_BASE_ALIGNMENT = 0x10000
_SMALLEST_IMAGE_BASE = 0x100000


def claim_label(agent: str, number: int) -> str:
    """How a claim in force is named wherever a report model or a reader meets it."""
    return f"{agent} claim {int(number)}"


@dataclass(frozen=True)
class ClaimInForce:
    """One claim of an answer in force, with its label and every technique it names."""

    agent: str
    number: int
    claim: str
    evidence_ref: str
    confidence: float | None
    # The round whose tool-less validation retry added it, or ``None``.
    added_by_retry_in_round: int | None = None
    # The first revision round that carried it forward unwritten, or ``None``.
    carried_since_round: int | None = None
    # The later wording it stands beside (``ClaimEvidence.carried_beside``), or ``""``.
    carried_beside: str = ""
    # The lines of the debate that name it (``ClaimEvidence.carried_contested_by``).
    carried_contested_by: tuple[str, ...] = ()
    # The technique ids the claim's block listed, in its order, each once.
    technique_ids: tuple[str, ...] = ()
    # Of those, the ids the catalogue does not have (``technique_id_valid``
    # false) and the ids an absence claim kept when asked
    # (``kept_after_absence_question``): the ATT&CK table's notes, per id.
    unverified_technique_ids: tuple[str, ...] = ()
    absence_kept_technique_ids: tuple[str, ...] = ()
    # Why it claims no technique, as the analyst wrote it (``ClaimEvidence.technique_reason``).
    technique_reason: str = ""
    # The mediator's rulings at the round limit on the lines that named it
    # (``ClaimEvidence.limit_rulings``), noted beside its evidence.
    limit_rulings: tuple[str, ...] = ()
    # The further detonations that reported after it was written, and those of them
    # its analyst never read (``pipeline.detonation_scope``).
    written_before: tuple[str, ...] = ()
    unread_detonations: tuple[str, ...] = ()

    @property
    def label(self) -> str:
        return claim_label(self.agent, self.number)


def _retry_round(claim: Any, field: str = "added_by_retry_in_round") -> int | None:
    value = getattr(claim, field, None)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def claims_in_force(isr_reports: Mapping[str, Any] | None) -> list[ClaimInForce]:
    """Every claim of every answer in force, numbered in its answer, in the answers' order.

    A claim is a block the analyst wrote: a block whose TECHNIQUE line listed
    several ids is read as one claim per id (``validation.claim_block_indexes``),
    and here it is one claim again, numbered once, with all of its ids.
    """
    from malspark.pipeline.detonation_scope import unread
    from malspark.pipeline.validation import claim_block_indexes

    out: list[ClaimInForce] = []
    for name, isr in (isr_reports or {}).items():
        agent = str(getattr(isr, "agent_id", "") or name)
        claims = list(getattr(isr, "claims", None) or [])
        firsts: dict[int, Any] = {}
        ids: dict[int, list[str]] = {}
        unverified: dict[int, list[str]] = {}
        kept: dict[int, list[str]] = {}
        for block, claim in zip(claim_block_indexes(claims), claims, strict=True):
            firsts.setdefault(block, claim)
            tid = str(getattr(claim, "technique_id", "") or "").strip()
            if not tid or tid in ids.setdefault(block, []):
                continue
            ids[block].append(tid)
            if getattr(claim, "technique_id_valid", True) is False:
                unverified.setdefault(block, []).append(tid)
            if getattr(claim, "kept_after_absence_question", False) is True:
                kept.setdefault(block, []).append(tid)
        for block, claim in firsts.items():
            confidence = getattr(claim, "confidence", None)
            out.append(
                ClaimInForce(
                    agent=agent,
                    number=block + 1,
                    claim=str(getattr(claim, "claim", "") or ""),
                    evidence_ref=str(getattr(claim, "evidence_ref", "") or ""),
                    confidence=float(confidence) if isinstance(confidence, int | float) else None,
                    added_by_retry_in_round=_retry_round(claim),
                    carried_since_round=_retry_round(claim, "carried_since_round"),
                    carried_beside=str(getattr(claim, "carried_beside", "") or ""),
                    carried_contested_by=tuple(getattr(claim, "carried_contested_by", None) or ()),
                    technique_ids=tuple(ids.get(block, ())),
                    unverified_technique_ids=tuple(unverified.get(block, ())),
                    absence_kept_technique_ids=tuple(kept.get(block, ())),
                    technique_reason=str(getattr(claim, "technique_reason", "") or ""),
                    limit_rulings=tuple(
                        r for r in getattr(claim, "limit_rulings", None) or () if isinstance(r, str)
                    ),
                    written_before=tuple(getattr(claim, "written_before", None) or ()),
                    unread_detonations=unread(claim),
                )
            )
    return out


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from _strings(item)
    elif hasattr(value, "model_dump"):
        yield from _strings(value.model_dump(mode="json"))


def body_text(report: MalwareReport) -> str:
    """What the report models wrote, as one text."""
    return "\n".join(text for name in BODY_FIELDS for text in _strings(getattr(report, name, None)))


def _address(digits: str) -> int:
    return int(digits, 16)


@lru_cache(maxsize=16)
def _address_pattern(prefixes: tuple[str, ...]) -> re.Pattern[str]:
    """``0x``, or one of ``prefixes`` in either case (and ``0x``), then four hex digits or more."""
    joined = "|".join(re.escape(prefix) for prefix in prefixes)
    named = r"|(?i:" + joined + r")(?:0x)?" if joined else ""
    return re.compile(r"(?<![0-9A-Za-z_])(?:0x" + named + r")([0-9a-fA-F]{4,16})\b")


def _address_re() -> re.Pattern[str]:
    """Code locations, by the prefixes every enabled source declares and the defaults."""
    from malspark.core.undeclared_tools import declared_labels

    labels = declared_labels()
    return _address_pattern((*labels.functions, *labels.data))


def code_names(text: str) -> dict[tuple[str, int | str], str]:
    """The code locations and API-style names ``text`` names: ``{key: as written}``.

    An address is keyed by its value, an API-style name by its lower case.
    """
    found: dict[tuple[str, int | str], str] = {}
    address_re = _address_re()
    for m in address_re.finditer(text):
        if not m.group(0).startswith("0x"):
            found.setdefault(("address", _address(m.group(1))), m.group(0))
    for m in _IDENTIFIER_RE.finditer(text):
        word = m.group(0)
        camel = any(ch.islower() for ch in word) and sum(ch.isupper() for ch in word) >= 2
        if camel and not address_re.fullmatch(word):
            found.setdefault(("name", word.lower()), word)
    return found


def _same_place(one: int, other: int) -> bool:
    """Equal, or the longer is the shorter plus an image base (64 KiB aligned, 1 MiB or more)."""
    if one == other:
        return True
    longer, shorter = (one, other) if one > other else (other, one)
    return (
        (longer - shorter) % _IMAGE_BASE_ALIGNMENT == 0
        and len(f"{longer:x}") > len(f"{shorter:x}")
        and longer - shorter >= _SMALLEST_IMAGE_BASE
    )


def addresses_in(text: str) -> frozenset[int]:
    """The value of every code location ``text`` names (:func:`_address_re`)."""
    return frozenset(addresses_named(text))


def addresses_named(text: str) -> dict[int, str]:
    """Every code location ``text`` names, by its value, as first written."""
    found: dict[int, str] = {}
    for m in _address_re().finditer(text):
        found.setdefault(_address(m.group(1)), m.group(0))
    return found


@dataclass(frozen=True)
class _Body:
    lowered: str
    addresses: frozenset[int]

    @classmethod
    def of(cls, text: str) -> _Body:
        return cls(
            lowered=text.lower(),
            addresses=addresses_in(text),
        )

    def cites(self, label: str) -> bool:
        """Whether the body names ``label`` whole, never as part of a longer label.

        "static claim 1" is not named by "static claim 12", nor by
        "nonstatic claim 1".
        """
        pattern = r"(?<![0-9A-Za-z_])" + re.escape(label.lower()) + r"(?![0-9])"
        return re.search(pattern, self.lowered) is not None

    def names(self, key: tuple[str, int | str]) -> bool:
        kind, value = key
        if kind == "address" and isinstance(value, int):
            return any(_same_place(value, held) for held in self.addresses)
        return str(value) in self.lowered


def coverage_of(claim: ClaimInForce, body: _Body) -> ClaimNotDiscussed | None:
    """The row for one claim the body does not name the code of, or ``None`` when it does."""
    if body.cites(claim.label):
        return None
    names = code_names(claim.claim)
    if names:
        missing = [written for key, written in names.items() if not body.names(key)]
        if not missing:
            return None
        return _row(
            claim,
            missing=missing,
            carried=len(names) - len(missing),
            named=len(names),
            counted="names",
        )
    words = {word.lower() for word in _WORD_RE.findall(claim.claim)}
    carried = sum(1 for word in words if word in body.lowered)
    if words and carried * 2 > len(words):
        return None
    return _row(claim, carried=carried, named=len(words), counted="words")


def _row(
    claim: ClaimInForce,
    *,
    missing: list[str] | None = None,
    carried: int = 0,
    named: int = 0,
    counted: str,
) -> ClaimNotDiscussed:
    return ClaimNotDiscussed(
        agent=claim.agent,
        claim_number=claim.number,
        claim=claim.claim,
        evidence_ref=claim.evidence_ref,
        confidence=claim.confidence,
        missing=list(missing or []),
        carried=carried,
        named=named,
        counted=counted,
        added_by_retry_in_round=claim.added_by_retry_in_round,
        carried_since_round=claim.carried_since_round,
        carried_beside=claim.carried_beside,
        carried_contested_by=list(claim.carried_contested_by),
        technique_ids=list(claim.technique_ids),
        unverified_technique_ids=list(claim.unverified_technique_ids),
        absence_kept_technique_ids=list(claim.absence_kept_technique_ids),
    )


def claims_not_discussed(
    report: MalwareReport, isr_reports: Mapping[str, Any] | None
) -> list[ClaimNotDiscussed]:
    """The claims in force whose code the report's body does not name, in the answers' order."""
    body = _Body.of(body_text(report))
    rows = [coverage_of(claim, body) for claim in claims_in_force(isr_reports)]
    return [row for row in rows if row is not None]


def record_claims(report: MalwareReport, isr_reports: Mapping[str, Any] | None) -> None:
    """Put on ``report`` every claim in force, and those its body does not discuss."""
    body = _Body.of(body_text(report))
    claims = claims_in_force(isr_reports)
    rows = [coverage_of(claim, body) for claim in claims]
    report.claims_not_discussed = [row for row in rows if row is not None]
    report.claims_in_force = [_in_force_row(claim) for claim in claims]


def record_quoted_lines(report: MalwareReport, entries: Any, pack: str = "") -> None:
    """Say on each claim in force of ``report`` whether the lines it quotes were found.

    Looked for in the run's ``entries`` (``EntryTexts``) they stand beside and in the triage
    ``pack`` (:mod:`~malspark.reporting.quoted_lines`); with no entries nothing is said.
    """
    if entries is None:
        return
    from malspark.reporting.quoted_lines import LinesRead

    lines = LinesRead(entries, pack)
    for row in report.claims_in_force:
        row.quoted_lines = [
            QuotedLineRow(entry_id=entry_id, state=state)
            for entry_id, state in lines.of(row.evidence_ref)
        ]


def _in_force_row(claim: ClaimInForce) -> ClaimInForceRow:
    return ClaimInForceRow(
        agent=claim.agent,
        claim_number=claim.number,
        claim=claim.claim,
        evidence_ref=claim.evidence_ref,
        confidence=claim.confidence,
        added_by_retry_in_round=claim.added_by_retry_in_round,
        carried_since_round=claim.carried_since_round,
        written_before=list(claim.written_before),
        carried_beside=claim.carried_beside,
        carried_contested_by=list(claim.carried_contested_by),
        limit_rulings=list(claim.limit_rulings),
        technique_ids=list(claim.technique_ids),
        unverified_technique_ids=list(claim.unverified_technique_ids),
        absence_kept_technique_ids=list(claim.absence_kept_technique_ids),
        technique_reason=claim.technique_reason,
    )


def in_force_rows(isr_reports: Mapping[str, Any] | None) -> list[ClaimInForceRow]:
    """The rows of :func:`record_claims` for a reader of the claims before it has run."""
    return [_in_force_row(claim) for claim in claims_in_force(isr_reports)]


def earlier_wordings(claims: Sequence[Any]) -> dict[tuple[str, int], int]:
    """The claims that are an earlier wording of one beside them: ``{(analyst, number): later}``.

    Read off ``carried_beside``, for rows and claims alike. ``later`` is the number of the
    claim that holds the later wording in the same analyst's answer; a mark naming no claim
    of the answer, or the claim itself, makes no earlier wording, so the claim is shown as
    any other. A later wording that has one of its own is followed to the last of them.
    """
    held = {(str(c.agent), claim_number(c)): c for c in claims}
    named = {
        (agent, number): later
        for (agent, number), c in held.items()
        if (later := carried_beside_number(c.carried_beside)) is not None
        and later != number
        and (agent, later) in held
    }
    # Each claim's last wording, or ``None`` in a circle of marks, which has none: its claims
    # are shown. Every claim is followed once.
    last: dict[tuple[str, int], int | None] = {}
    for start in named:
        agent, passed, at = start[0], dict.fromkeys([start]), start
        while at in named and at not in last:
            at = (agent, named[at])
            if at in passed:
                break
            passed[at] = None
        found = last[at] if at in last else None if at in named else at[1]
        last.update((key, found) for key in passed if key in named)
    return {key: number for key, number in last.items() if number is not None}


def objection_mark(claim: Any, reason: Callable[[str, str], str] | None = None) -> str:
    """The short mark of a claim an objection of the debate names, or ``""``; for claims and
    rows alike.

    The lines that name it and that the mediator upheld at the round limit, each once, else the
    lines that contested it. The mediator's ruling is the last word on a claim: one that upheld
    no line naming it leaves no mark, whatever contested the claim before. The mark says that a
    line names the claim and never which side the claim is on: a line names the claims on both
    of its sides (``limit_rulings.ruling_note``), and no field of the record tells them apart.
    ``reason`` writes what follows an upheld line, given the line and the ruling's reason;
    without it the reason is left to the note that stands beside the claim's evidence.
    """
    ruled = _rulings_read(claim)
    if ruled:
        upheld = {line: why for line, held, why in reversed(ruled) if held}
        return "; ".join(
            f"objection {line}, which the mediator upheld, names it"
            + (reason(line, upheld[line]) if reason is not None else "")
            for line in dict.fromkeys(line for line, held, _why in ruled if held)
        )
    lines = claim.carried_contested_by
    return objections_name(lines) if lines else ""


# What stands on a claim, for a line that names several claims by their labels alone.
UPHELD_KIND = "named by an objection the mediator upheld"
NOT_UPHELD_KIND = "named by an objection the mediator did not uphold"
OBJECTION_KIND = "named by an objection"
CARRIED_KIND = "carried forward unwritten"
RULED_KIND = "ruled on by the mediator"
BESIDE_KIND = "an earlier wording of a claim written again"
RETRY_KIND = "added by a tool-less retry"


def short_notes(claim: Any) -> tuple[str, tuple[str, ...]]:
    """The notes that stand beside a claim's evidence (``isr_models.retry_added_marker``,
    ``carried_note``) in a few words, for a claim shown by its opening, and their kinds.

    A ruling is said with its decision and without its reason, which the claim read whole holds.
    """
    from malspark.schemas.isr_models import retry_added_marker

    said: dict[str, str] = {}
    ruled = _rulings_read(claim)
    for line, held, _why in ruled:
        decided = "upheld" if held else "did not uphold"
        said[f"objection {line}, which the mediator {decided}, names it"] = (
            UPHELD_KIND if held else NOT_UPHELD_KIND
        )
    if len(ruled) < len(claim.limit_rulings):
        said[RULED_KIND] = RULED_KIND
    if lines := [line for line in claim.carried_contested_by if line not in {r[0] for r in ruled}]:
        said[objections_name(lines)] = OBJECTION_KIND
    if claim.carried_beside:
        said[f"an earlier wording of {claim.carried_beside}"] = BESIDE_KIND
    elif isinstance(claim.carried_since_round, int):
        since = f" since round {claim.carried_since_round}" if claim.carried_since_round else ""
        said[f"{CARRIED_KIND}{since}"] = CARRIED_KIND
    if claim.added_by_retry_in_round is not None:
        said[retry_added_marker(claim.added_by_retry_in_round)] = RETRY_KIND
    return "; ".join(said), tuple(dict.fromkeys(said.values()))


def named_by_an_objection(claim: Any) -> bool:
    """Whether a blocking line of the debate names the claim, whatever was ruled on it."""
    return bool(claim.carried_contested_by or _rulings_read(claim))


def _rulings_read(claim: Any) -> list[tuple[str, bool, str]]:
    from malspark.pipeline.limit_rulings import ruling_read

    return [read for note in claim.limit_rulings if (read := ruling_read(note)) is not None]


def claim_number(claim: Any) -> int:
    """A claim's number in its answer, of a :class:`ClaimInForce` or a stored row."""
    return int(claim.number if isinstance(claim, ClaimInForce) else claim.claim_number)


def undiscussed_counted(report: Any) -> int:
    """How many of the claims the body does not discuss the bundle counts without printing.

    The earlier wordings among them, whose later one it prints; in a report stored before it
    kept every claim in force, the ones :func:`counted_not_printed` names.
    """
    rows = list(getattr(report, "claims_not_discussed", None) or [])
    held = list(getattr(report, "claims_in_force", None) or [])
    if not held:
        return sum(map(counted_not_printed, rows))
    earlier = earlier_wordings(held)
    return sum((str(row.agent), row.claim_number) in earlier for row in rows)


def counted_not_printed(row: Any) -> bool:
    """Whether the list of undiscussed claims counts one without printing it, in a report
    that holds that list alone (``claims_in_force`` empty).

    One a revision carried forward unwritten is counted for its analyst. One a
    further turn left as it was (round 0) is printed: no revision passed over it.
    """
    since = getattr(row, "carried_since_round", None)
    return isinstance(since, int) and not isinstance(since, bool) and since > 0


def carried_sentence(row: ClaimNotDiscussed, *, name: Callable[[str], str] | None = None) -> str:
    """What the check found for one listed claim, in words.

    ``name`` writes each name the body never names before the sentence is
    joined: a renderer passes its value writer, since the names are read off
    an analyst's claim; without it each name is joined as the claim wrote it.
    """
    if row.missing:
        return "the body never names " + ", ".join(map(name or str, row.missing))
    if not row.named:
        return "it names nothing the check can look for"
    return f"the body carries {row.carried} of the {row.named} {row.counted} it names"
