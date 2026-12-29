"""ISR merging utilities for hierarchical chunk-and-summarize analysis.

Problem: When a large malware sample is split into N chunks, each chunk
produces an independent AgentISR with its own claims, technique IDs, and
confidence scores. These must be intelligently merged into a single
authoritative ISR before the negotiation loop.

Design:
  merge_chunk_isrs() implements a three-step hierarchical merge:

  1. Claim deduplication: two claims are one only when they carry the same
     technique_id (or both carry none) and the same sentence, spacing and case
     aside. The one with the highest confidence stands for both, and the
     ledger ids the other cites join its evidence. Two different sentences
     under one technique are two findings and both stay. Both also stay where
     one states which entries it cites for an absence (``NOT IN:``) and the
     other says it only in its words, and where neither states it and the
     words of an evidence line deny (``with_evidence_of``).

  2. Order: claims with a technique_id come first, then the others, each group
     by confidence.

  3. Dissent reconciliation: All dissent_items across all chunks are merged
     and deduplicated. This ensures that a legitimate dispute raised in one
     chunk's context is preserved.

  The resulting merged ISR receives:
    - revision_round = max(chunk ISR revision_rounds)
    - agent_id and domain from the first chunk ISR
    - every chunk's findings and artifacts, each exact duplicate once
    - the CLAIM blocks of every chunk whose confidence was not read, and the
      claim headings under its DISPUTES section, for the validation turn
    - when no chunk yielded a claim, the chunks' prose and the status a chunk
      reported for itself; beside claims, that prose is stated as unread.

Every claim is kept: no count cap. The judge's prompt is sized from the
judge's own window, and it says so when it has to shorten what it shows.
"""

from __future__ import annotations

from collections.abc import Iterable

from pydantic import BaseModel

from malspark.analysis.evidence_quotes import without_quotations
from malspark.analysis.sandbox_sections import ITEM_ID_RE
from malspark.analysis.stated_absence import (
    holds_label,
    ids_as_line,
    stated_absences,
    without_labels,
)
from malspark.core.logger import logger
from malspark.schemas.evidence import ENTRY_ID_RE
from malspark.schemas.isr_models import AgentISR, ClaimEvidence


def _ranks_above(claim: ClaimEvidence, kept: ClaimEvidence) -> bool:
    """Whether ``claim`` stands for ``kept``, the same sentence under the same technique.

    A claim that reads as absence, kept when its analyst was asked, never takes
    the place of one that does not carry that note. Otherwise the higher
    confidence wins.
    """
    if claim.kept_after_absence_question != kept.kept_after_absence_question:
        return not claim.kept_after_absence_question
    return claim.confidence > kept.confidence


def _ids(text: str) -> dict[str, None]:
    """The ledger entry and sandbox item ids ``text`` writes, lower-cased, in order."""
    found = [*ENTRY_ID_RE.findall(text), *ITEM_ID_RE.findall(text)]
    return dict.fromkeys(i.lower() for i in found)


def _denies_in_words(words: str) -> bool:
    """Whether ``words`` hold a negation, as the support reader reads one.

    What is quoted after an entry's id is the entry's text and denies nothing;
    marks elsewhere may stand around a denial of the analyst's own.
    """
    from malspark.pipeline.validation import _holds_a_negation, _negates

    words = without_quotations(words, of_an_entry=True)
    return _holds_a_negation(words) or _negates(words)


def with_evidence_of(kept: ClaimEvidence, other: ClaimEvidence) -> ClaimEvidence | None:
    """``kept`` citing also the ids ``other``, the same claim from another part, cites.

    ``kept``'s own line stays whole, and ``kept`` itself is returned where
    ``other`` adds nothing. An id either cites for what is not in it
    (``stated_absence``) stays cited so, unless one of them cites it for what is
    there. A claim that states nothing and negates nothing cites every id for
    what is there. ``None``, the two are not one claim, where one states and the
    other states nothing but holds a negation: only its own words say what each
    of its ids is for, and a line that states is not read by its words. Nor are
    they where neither states and an evidence line denies in its words, unless
    both do and ``other`` cites no more: ids alone would lose those words, or
    come under them.
    """
    line = kept.evidence_ref
    said, others = stated_absences(line), stated_absences(other.evidence_ref)
    if (said is None) != (others is None):
        silent = kept if said is None else other
        if _denies_in_words(f"{silent.claim} {silent.evidence_ref}"):
            return None
    written, cited = _ids(line), _ids(other.evidence_ref)
    if said is None and others is None:
        # A label with no id after it states nothing and is no denial either.
        denies = _denies_in_words(without_labels(line))
        if denies != _denies_in_words(without_labels(other.evidence_ref)) or (
            denies and not cited.keys() <= written.keys()
        ):
            return None
    absent = others or frozenset()
    there = written.keys() - (said or frozenset())
    more = [i for i in cited if i not in absent and i not in there]
    missing = [i for i in cited if i in absent and i not in written]
    if not more and not missing:
        return kept
    line = line.rstrip(" ;,")
    if holds_label(line):
        # "also" ends what the label before it governs.
        line = f"{line}; {'also ' if more else ''}{ids_as_line(more, missing)}"
    else:
        line = ", ".join(p for p in (line, *(f"[{i}]" for i in more)) if p)
        line = "; ".join(p for p in (line, ids_as_line((), missing)) if p)
    return kept.model_copy(update={"evidence_ref": line})


def _join_claim(same: list[ClaimEvidence], claim: ClaimEvidence) -> None:
    """Join ``claim`` to the first of ``same`` it is one claim with, or add it to them.

    ``same`` holds the claims of one technique and sentence kept so far.
    """
    for place, existing in enumerate(same):
        above = _ranks_above(claim, existing)
        joined = with_evidence_of(claim, existing) if above else with_evidence_of(existing, claim)
        if joined is not None:
            same[place] = joined
            return
    same.append(claim)


def _once[M: BaseModel](items: Iterable[M]) -> list[M]:
    """``items`` in order, each exact duplicate (same fields) kept once."""
    seen: set[str] = set()
    out: list[M] = []
    for item in items:
        key = item.model_dump_json()
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def merge_chunk_isrs(chunk_isrs: list[AgentISR]) -> AgentISR:
    """Merge multiple per-chunk AgentISRs into a single consolidated ISR.

    Args:
        chunk_isrs: Ordered list of AgentISR objects — one per chunk, in the
                    order the chunks were analyzed. Must be non-empty.

    Returns:
        A single AgentISR that represents the combined findings across all
        chunks. The merged ISR is suitable for direct injection into the
        negotiation loop.

    Raises:
        ValueError: If chunk_isrs is empty.
    """
    if not chunk_isrs:
        raise ValueError("merge_chunk_isrs() requires at least one AgentISR.")

    if len(chunk_isrs) == 1:
        return chunk_isrs[0]

    first = chunk_isrs[0]
    agent_id = first.agent_id
    domain = first.domain
    max_round = max(isr.revision_round for isr in chunk_isrs)

    logger.info(
        "Merging %d chunk ISRs for agent='%s' domain='%s'.",
        len(chunk_isrs),
        agent_id,
        domain,
    )

    # ------------------------------------------------------------------
    # Step 1: One claim per technique and sentence
    # ------------------------------------------------------------------
    best: dict[tuple[str | None, str], list[ClaimEvidence]] = {}
    for isr in chunk_isrs:
        for claim in isr.claims:
            key = (claim.technique_id, " ".join(claim.claim.split()).casefold())
            _join_claim(best.setdefault(key, []), claim)
    kept = [claim for same in best.values() for claim in same]

    # ------------------------------------------------------------------
    # Step 2: Order
    # ------------------------------------------------------------------
    # Claims with a technique come first (they have explicit TTPs — higher value)
    keyed_sorted = sorted(
        (c for c in kept if c.technique_id is not None),
        key=lambda c: c.confidence,
        reverse=True,
    )
    unkeyed_sorted = sorted(
        (c for c in kept if c.technique_id is None),
        key=lambda c: c.confidence,
        reverse=True,
    )

    # Every claim is kept. A count cap here dropped an analyst's claims past
    # the twentieth, lowest confidence first and said so only at debug level;
    # what reads the merged ISR next — the judge's prompt — is sized from its
    # own window and says so when it must shorten.
    all_claims = keyed_sorted + unkeyed_sorted

    # ------------------------------------------------------------------
    # Step 3: Merge dissent items (deduped)
    # ------------------------------------------------------------------
    seen_dissent: set[str] = set()
    merged_dissent: list[str] = []
    for isr in chunk_isrs:
        for item in isr.dissent_items:
            normalized = item.strip().lower()
            if normalized not in seen_dissent:
                seen_dissent.add(normalized)
                merged_dissent.append(item)

    merged = AgentISR(
        agent_id=agent_id,
        domain=domain,
        claims=all_claims,
        dissent_items=merged_dissent,
        revision_round=max_round,
        findings=_once(f for isr in chunk_isrs for f in isr.findings),
        artifacts=_once(a for isr in chunk_isrs for a in isr.artifacts),
        open_questions=_once(q for isr in chunk_isrs for q in isr.open_questions),
    )
    # Each chunk's answer is part of the merged one: claims a chunk began and
    # did not have read are not in the merged findings either.
    reasons = [str(getattr(isr, "claims_unread_reason", "") or "") for isr in chunk_isrs]
    # The prose of a chunk that parsed into no claim, and the status it
    # reported for itself, describe the merged answer only when no chunk
    # yielded a claim; beside claims, the prose is stated as not in them.
    prose = [isr.unparsed_answer for isr in chunk_isrs if isr.unparsed_answer]
    if all_claims:
        if prose:
            reasons.append(
                f"{len(prose)} of {len(chunk_isrs)} parts answered in prose that parsed "
                "into no claim; that prose is not in the merged findings."
            )
    else:
        reporting = [isr for isr in chunk_isrs if isr.status]
        told = next((isr for isr in reporting if isr.unparsed_answer), None)
        told = told or (reporting[0] if reporting else None)
        if told is not None:
            merged.status = told.status
            merged.status_reason = told.status_reason
    merged.note_claims_unread(" ".join(reason for reason in dict.fromkeys(reasons) if reason))
    merged.note_parse(
        unparsed_answer="" if all_claims else "\n\n".join(prose),
        blocks_without_confidence=sum(isr.blocks_without_confidence for isr in chunk_isrs),
        confidence_unreadable=[v for isr in chunk_isrs for v in isr.confidence_unreadable],
    )
    merged.note_claims_under_disputes(
        sum(int(getattr(isr, "claims_under_disputes", 0) or 0) for isr in chunk_isrs)
    )
    # Asked when every chunk that wrote such headings was asked about them.
    if merged.claims_under_disputes and all(
        isr.claims_under_disputes_asked for isr in chunk_isrs if isr.claims_under_disputes
    ):
        merged.note_claims_under_disputes_asked()

    keyed_kept = sum(1 for c in all_claims if c.technique_id)
    unkeyed_kept = len(all_claims) - keyed_kept
    logger.info(
        "Merged ISR for '%s': %d claims kept (%d with TTP, %d unkeyed), %d dissent items.",
        agent_id,
        len(all_claims),
        keyed_kept,
        unkeyed_kept,
        len(merged_dissent),
    )

    return merged
