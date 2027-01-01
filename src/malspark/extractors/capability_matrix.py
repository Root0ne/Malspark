"""Build the MITRE ATT&CK capability matrix (tactic x technique heatmap).

A projection, and only a projection. Two inputs:

  - the judge's STIX bundle — the attack-patterns it emitted and the confidence
    it put on each relationship;
  - ``isr_reports`` — the analysts' own claims, which add the technique ids and
    the evidence quotes the judge did not carry over.

An id the ATT&CK catalogue does not have is carried through to the matrix and
marked (``technique_id_valid``), not dropped: it is the producer's answer, and
the report is where a reader is told it does not resolve. That holds for the
judge as much as for an analyst — the judge's ids are checked here because the
judge has no later loop to be told in. It does not reach ``ttp_mappings``,
which is the *published* technique list every other technique surface of the
report is built from, and which therefore names only techniques this run
found.

Neither input is adjusted here. The cap this module used to apply — halving the
confidence of an obfuscation or injection claim whose supporting static
evidence the module could not find — is gone: the analyst's number is the
analyst's, and an unsupported claim is now something the analyst is told about
in its own loop, not something a matrix builder quietly discounts.

The vendored technique table gives the name and the tactic phases for any
ATT&CK id — a file read, not an index build.

The output is two complementary structures:
  - ``CapabilityCell[]`` — one row per (tactic, technique) pair for the
    heatmap UI.
  - ``TTPMapping[]`` — one row per technique with all the evidence quotes,
    confidence, contributing layers; this is what the narrative agent reads.

The mapping ``technique_phase_slug -> (tactic_id, tactic_name)`` is resolved
from the vendored tactic catalogue, which the ATT&CK update script writes from
the same bundles (so new releases map with no code change). The inlined
``_TACTIC_TABLE`` below is kept only as a fallback for when that file cannot be
read.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, NamedTuple

from malspark.analysis.corroboration import SampleActs, corroboration_row
from malspark.analysis.corroboration import corroborated as stands_on_two
from malspark.analysis.evidence_roots import RootCount, layers_and_roots, run_roots
from malspark.analysis.sandbox_sections import cited_item_ids
from malspark.analysis.stated_absence import absences_of
from malspark.analysis.technique_ids import says_no_technique, written_technique_id
from malspark.analysis.technique_rows import TechniqueRows
from malspark.core.logger import logger
from malspark.extractors.act_rows import (
    NO_ROW_CODE,
    ActRows,
    OfferedEntry,
    ReadCode,
    RowCheck,
    refusal_finding,
    row_not_found,
)
from malspark.pipeline.evidence_summary import asserting_entries
from malspark.reporting.export_gate import TECHNIQUE_WITHOUT_A_SOURCE, names_nothing
from malspark.reporting.models import CapabilityCell, MalwareReport, TTPMapping
from malspark.schemas.evidence import ENTRY_ID_RE, entry_ids_in
from malspark.schemas.isr_models import (
    ABSENCE_TECHNIQUE_MARKER,
    CAPABILITY_NOTE_JOINER,
    JUDGE_ANSWER_UNREAD_NOTE,
    JUDGE_CONTRADICTED_NOTE,
    JUDGE_ONLY_TECHNIQUE_MARKER,
    JUDGE_UNCONFIRMED_TECHNIQUE_MARKER,
    NO_ANSWER_AND_NO_ROW_REASON,
    ROW_GIVEN_AS,
    ROW_NOT_FOUND,
    UNREAD_ANSWER_AND_NO_ROW_REASON,
    beside_note,
    carried_marker,
    failed_calls_marker,
    judge_and_findings_note,
    judge_dropped_reason,
    judge_kept_note,
    judge_map_refused_reason,
    judge_not_answered_reason,
    judge_row_note,
    judge_without_a_row_reason,
    retry_added_marker,
    with_beside_note,
)
from malspark.schemas.judgement import BENIGN_VERDICT
from malspark.schemas.stix_models import (
    EARLIER_RUN_PROPERTY,
    SIMILAR_CASES_PROPERTY,
    TECHNIQUE_REVIEW_PROPERTY,
    TechniqueReview,
    stated_confidence,
)

# Fallback MITRE ATT&CK Enterprise tactic catalogue. Used only when the
# vendored tactic catalogue is unavailable. ``kill_chain_phases`` in the STIX
# bundle uses the slug form ("stealth"); we map each slug to the canonical TA-id
# and the name the release that files techniques under that slug gives it.
# Since v19 the bundle files TA0005 under ``stealth`` and the new TA0112 under
# ``defense-impairment``; the pre-v19 ``defense-evasion`` slug stays for ids a
# stored run carries from an older release, under that release's name.
_TACTIC_TABLE: tuple[tuple[str, str, str], ...] = (
    ("TA0043", "reconnaissance", "Reconnaissance"),
    ("TA0042", "resource-development", "Resource Development"),
    ("TA0001", "initial-access", "Initial Access"),
    ("TA0002", "execution", "Execution"),
    ("TA0003", "persistence", "Persistence"),
    ("TA0004", "privilege-escalation", "Privilege Escalation"),
    ("TA0005", "defense-evasion", "Defense Evasion"),
    ("TA0005", "stealth", "Stealth"),
    ("TA0112", "defense-impairment", "Defense Impairment"),
    ("TA0006", "credential-access", "Credential Access"),
    ("TA0007", "discovery", "Discovery"),
    ("TA0008", "lateral-movement", "Lateral Movement"),
    ("TA0009", "collection", "Collection"),
    ("TA0011", "command-and-control", "Command and Control"),
    ("TA0010", "exfiltration", "Exfiltration"),
    ("TA0040", "impact", "Impact"),
)

_TACTIC_BY_SLUG: dict[str, tuple[str, str]] = {
    slug: (tid, name) for tid, slug, name in _TACTIC_TABLE
}

# The fallback table's name per TA-id: the newer slug's, which stands after the
# older one. The console holds the same names for a row that carries only an id.
_TACTIC_NAME_BY_ID: dict[str, str] = {tid: name for tid, _slug, name in _TACTIC_TABLE}

# The name a report without ``MalwareReport.tactic_names`` was written with for a
# tactic only its rule rows are under, where it is not the catalogue's.
_TACTIC_NAMES_BEFORE_RECORDED: dict[str, str] = {"TA0005": "Defense Evasion"}


def tactic_order(domain: str = "enterprise") -> tuple[tuple[str, str], ...]:
    """A domain's tactics as ``(tactic_id, name)``, in the ATT&CK matrix's column order.

    The order is the column positions the vendored tactic catalogue carries,
    which the ATT&CK update script writes from the bundle's own matrix, and the
    name is the catalogue's. A tactic the catalogue gives no position is not in
    the tuple, and a catalogue with none (or none readable) gives an empty one:
    no order is made up here, and the inlined fallback table orders nothing. A
    new tuple on every call.
    """
    from malspark.memory import attck_loader

    try:
        columns = attck_loader._technique_table()[1].get(domain, {})
    except Exception as exc:  # noqa: BLE001 — a catalogue read degrades, never raises
        logger.debug("capability_matrix: no tactic catalogue for %s (%s)", domain, exc)
        return ()
    placed: dict[str, tuple[int, str]] = {}
    for column in columns.values():
        if column.position is None or not column.tactic_id:
            continue
        held = placed.get(column.tactic_id)
        if held is None or column.position < held[0]:
            placed[column.tactic_id] = (column.position, column.name)
    return tuple(
        (tid, name or _TACTIC_NAME_BY_ID.get(tid, ""))
        for tid, (_position, name) in sorted(placed.items(), key=lambda item: item[1][0])
    )


def _written_tactic_names(rows: Iterable[CapabilityCell | TTPMapping]) -> dict[str, str]:
    """``{tactic_id: name}`` as ``rows`` write it, the first row that names an id deciding."""
    names: dict[str, str] = {}
    for row in rows:
        name = row.tactic_name.strip()
        if row.tactic and name and name != row.tactic:
            names.setdefault(row.tactic, name)
    return names


def tactic_names(report: MalwareReport) -> dict[str, str]:
    """``{tactic_id: name}`` for every surface of one report: one name per tactic.

    The name the report's own rows carry, so a stored report keeps the one it
    was written with when a later release renames the tactic. A tactic no row
    is under (a technique only rules named) has the name recorded beside the
    rows (``MalwareReport.tactic_names``); one whose rows carry the id alone has
    the catalogue's.
    """
    from malspark.memory import attck_loader

    names = dict(_TACTIC_NAME_BY_ID)
    try:
        for columns in attck_loader._technique_table()[1].values():
            names.update({c.tactic_id: c.name for c in columns.values() if c.tactic_id and c.name})
    except Exception as exc:  # noqa: BLE001 — a catalogue read degrades, never raises
        logger.debug("capability_matrix: no tactic catalogue (%s)", exc)
    rows: list[CapabilityCell | TTPMapping] = [*report.capability_matrix, *report.ttp_mappings]
    under = {row.tactic for row in rows}
    recorded = report.tactic_names or _TACTIC_NAMES_BEFORE_RECORDED
    names.update({tid: name for tid, name in recorded.items() if tid not in under})
    names.update(_written_tactic_names(rows))
    return names


def rule_tactic_names(technique_ids: Iterable[str]) -> dict[str, str]:
    """``{tactic_id: name}`` of the catalogue for the tactics ``technique_ids`` are under."""
    names: dict[str, str] = {}
    for tid in technique_ids:
        (_name, slug), domain = _resolve_technique_meta(tid)
        tactic_id, tactic_name = _resolve_tactic(slug, domain)
        if tactic_id:
            names.setdefault(tactic_id, tactic_name)
    return names


def build_capability_matrix(
    *,
    stix_output: dict[str, Any] | None,
    isr_reports: dict[str, Any] | None,
    sample: dict[str, Any] | None = None,
    ledger: Sequence[Any] | None = None,
    verdict: str | None = None,
) -> tuple[list[CapabilityCell], list[TTPMapping]]:
    """Return ``(capability_cells, ttp_mappings)`` for the report.

    ``verdict`` is the run's. Under Benign no technique is published: every
    cell stays in the matrix with :data:`BENIGN_TECHNIQUE_REASON` first, then
    the reason it already had, then the judge's own words about it where it
    gave any (its reason when asked, its attack-pattern's description), whole.
    Every other verdict, and none, publishes by the rules below.

    Both lists are sorted by descending confidence so the UI renders the
    most relevant rows first.

    ``sample`` is the routed platform and file type. With it, a technique from
    an ATT&CK domain the sample cannot host — two enterprise-only ids on an
    Android package, in the run that made the case — joins the rule an
    unresolvable id already follows: kept in the matrix with the reason
    written beside it, and out of the published list. Without it the question
    is not asked, which is the same fall-open answer the validator gives.

    ``ledger`` is the run's tool calls. With any, each row states the distinct
    evidence roots its analysts' statements cite (``analysis.evidence_roots``)
    beside the layers that named it; nothing reads the count to decide.
    Without it the row states none.

    With a ledger a technique none of whose statements cites an entry that
    shows it is looked for (:func:`_looked_up`) and is not published where
    nothing is found (``reporting.export_gate``).
    """
    techniques = _collect_techniques(stix_output, isr_reports, ledger)
    if not techniques:
        return [], []
    roots_of = run_roots(ledger) if ledger else None
    asserting = asserting_entries(ledger)
    rows = _corroboration_rows(isr_reports, ledger)
    # The run's entries in ledger order, the order a technique's evidence is
    # listed in, less the entries that only looked the catalogue up, which are
    # in no technique's evidence; ``None`` without a ledger.
    entry_order: dict[str, int] | None = None
    if ledger:
        entry_order = {}
        looked_up = _catalogue_lookups(ledger)
        for entry in ledger:
            if (eid := _entry_id(entry)) not in looked_up:
                entry_order.setdefault(eid, len(entry_order))

    out_of_scope = _out_of_scope(list(techniques), sample)
    review = technique_review(stix_output)
    benign = str(verdict or "").strip() == BENIGN_VERDICT
    described = _judge_technique_descriptions(stix_output)
    # What a technique without a source is looked for in: no call that only looked
    # the catalogue up.
    searched = [e for e in ledger or () if (eid := _entry_id(e)) and eid in (entry_order or {})]
    earlier = earlier_run_techniques(stix_output)
    similar = similar_case_techniques(stix_output)
    # What the run recorded of the sample's own processes, read once and only where a
    # published technique a rule asserted has no analyst claim.
    acts: SampleActs | None = None

    cells: list[CapabilityCell] = []
    mappings: list[TTPMapping] = []
    for tid, info in techniques.items():
        (name, tactic_slug), tactic_domain = _resolve_technique_meta(tid)
        evidence = info["evidence"]
        # The highest number any source put on this technique. Taken once, here,
        # rather than accumulated into the row as it was collected, and
        # ``None`` when no source gave one: a technique the judge named with no
        # number — every one it names alone under a verdict with no malware
        # object to hang an edge on — is not a technique at confidence zero.
        confidence = max((float(c) for c in info.get("confidences") or ()), default=None)
        # Who stated that number: the first source whose number it is. The two
        # lists are appended together, so a source that stated no number is
        # never named as the producer of someone else's.
        stated_by = next(
            (
                who
                for c, who in zip(
                    info.get("confidences") or (), info.get("stated_by") or (), strict=True
                )
                if float(c) == confidence
            ),
            "",
        )
        layers = info.get("layers") or []
        valid = bool(info.get("valid", True))
        statements = info.get("statements") or []
        independent, identical = independent_statements([(s.layer, s.text) for s in statements])
        # The layers that named it only in claims a tool-less retry added and
        # nothing of their own backs: named, and not counted as naming it.
        backed_layers = info.get("backed_layers") or set()
        retry_only = [
            said.layer
            for said, _round in info.get("retry_statements") or []
            if said.layer not in backed_layers
        ]
        retry_only = list(dict.fromkeys(retry_only))
        counted = RootCount()
        if roots_of is not None:
            counted.read(roots_of, info.get("cited") or [], asserting.get(tid.upper(), ()))
        row = corroboration_row(rows.get(tid.upper())) if rows else {}
        # A technique the judge mapped rests on the entries it mapped it to.
        held = list(row.get("sources") or []) or list(info.get("mapped_entries") or [])
        # The sources cited only to state an absence: shown apart from its evidence.
        absent = [s for s in row.get("absence_sources") or [] if s in held]
        evidence_ids = _technique_evidence(info, held, entry_order)
        support = str(row.get("support") or "")
        # Corroboration is two sayers (analyst layers in statements of their
        # own, and the rules that assert it) and, where the ledger was read,
        # the corroboration record's own decision on its sources: one pack row
        # restated by five analysts is one source, and a technique no source
        # of which is behaviour is not corroborated.
        corroborated = stands_on_two(row) if "sources" in row else len(independent) >= 2

        # Never emit a zero-confidence cell with no evidence and no contributing
        # source — it is an empty claim the UI would render as a "verified"
        # capability and the narrative agent would expand into prose. A
        # technique the judge named always has a source (the judge), so this
        # only catches a row nothing actually asserted.
        if not confidence and not evidence and not layers:
            continue

        tactic_id, tactic_name = _resolve_tactic(tactic_slug, tactic_domain)
        domain, platforms = _catalogue_scope(tid)
        # The cell keeps an id the catalogue rejected or the sample cannot
        # host, with the reason written beside it: it is the producer's answer
        # and deleting it would delete the record of it. The mapping does not,
        # because ``ttp_mappings`` is the published technique list — the
        # report's ATT&CK section, its References, the STIX attack-patterns and
        # ``/reports/{id}/mitre`` are all built from it — and a technique a
        # check rejected is not one this run found.
        # The judge's word on a technique it was asked about after its verdict
        # (``techniques_for_the_judge``): one it dropped is not published and
        # says so in the judge's words, one it kept is published — a finding's
        # technique included, since the judge is the check that asked about
        # it — on the row its answer names, and one it left out of an answer to
        # a question that asked for that row is not published. One it gave no
        # answer for at all, or none that could be read, is what it would have
        # been without the question, marked as not confirmed, unless nothing
        # cited for it can show an act.
        asked = review is not None and tid in review.asked
        decided = review.decision_for(tid) if review is not None and asked else None
        kept = decided is not None and decided.decision == "keep" and not decided.declined_by_check
        unread = review is not None and decided is None and tid in review.unread
        left_out = (
            review is not None
            and review.rows_asked
            and not review.unanswered
            and decided is None
            and not unread
        )
        # The check's finding the question carried, when it was asked with one: said
        # where the judge dropped the technique, as what it was asked after, and no
        # doubt beside a published one (``validation.RECORDED_NOT_LISTED``).
        undescribed = (
            (review.undescribed.get(tid, "") if review is not None else "") if asked else ""
        )
        # The fact that only processes outside the sample's tree stand behind
        # it, when it was asked with that: published only on a keep.
        foreign = (review.foreign.get(tid, "") if review is not None else "") if asked else ""
        # A map a check refused adds nothing, and takes nothing from an analyst's claim.
        refused_map = (
            decided is not None
            and decided.declined_by_check not in ("", NO_ROW_CODE)
            and not info.get("claimed")
        )
        # What is found for a technique whose own statements cite nothing:
        # looked for before it is withheld for that.
        found = _Found()
        if not valid:
            not_published = unknown_id_reason(tid)
        elif out_of_scope.get(tid) and not refused_map:
            not_published = out_of_scope[tid]
        elif decided is not None and decided.decision == "drop":
            not_published = judge_dropped_reason(
                decided.reason, contradicted=review is not None and tid in review.contradicted
            )
            asked_after = " and ".join(fact for fact in (undescribed, foreign) if fact)
            if asked_after:
                not_published = f"{not_published}, asked after {asked_after}"
        elif decided is not None and decided.declined_by_check == NO_ROW_CODE:
            not_published = judge_without_a_row_reason(
                "keep" if decided.decision == "keep" else "map", decided.check_finding
            )
        elif decided is not None and refused_map:
            not_published = judge_map_refused_reason(
                _map_refusal(decided, sample),
                checked=decided.declined_by_check != CHECK_NOT_RUN,
            )
        elif (foreign and decided is None) or (asked and left_out):
            not_published = judge_not_answered_reason(foreign, unread=unread)
        elif not info.get("claimed") and not kept:
            not_published = FINDING_ONLY_REASON
        elif review is not None and tid in review.without_a_row:
            not_published = (
                UNREAD_ANSWER_AND_NO_ROW_REASON if unread else NO_ANSWER_AND_NO_ROW_REASON
            )
        elif entry_order is not None and names_nothing(
            [eid for eid in evidence_ids if eid not in absent],
            [s for s in held if s not in absent and not ENTRY_ID_RE.fullmatch(str(s).strip())],
        ):
            found = _looked_up(tid, info, described.get(tid, ""), searched, absent)
            not_published = "" if found.entries or found.items else TECHNIQUE_WITHOUT_A_SOURCE
        else:
            not_published = ""
        notes: list[str] = []
        if found.entries or found.items:
            evidence_ids = list(dict.fromkeys([*evidence_ids, *found.entries]))
            held = list(dict.fromkeys([*held, *found.items]))
            notes.extend([found.note] if found.note else [])
        if ledger and info.get("claimed") and "sources" not in row:
            # No corroboration record speaks for a technique an analyst claimed:
            # the count above is the analysts' independent statements alone, and
            # the row says that is what it rests on, told apart: a record that
            # could not be read, or one with no row. Without a ledger nothing
            # was read, and a technique no analyst claimed rests on no count.
            notes.append(
                CORROBORATION_NOT_READ_NOTE if ledger and not rows else NO_CORROBORATION_ROW_NOTE
            )
        if info.get("noted") and all(info["noted"]):
            # Every analyst claim naming it reads as absence and was kept
            # when asked. Published all the same: the analyst decided.
            notes.append(ABSENCE_TECHNIQUE_MARKER)
        elif info.get("judge_named") and not info.get("analyst_claimed") and not not_published:
            # The judge named it and no analyst claim carries it: published by
            # the rule for a technique the judge states, and the row says so —
            # naming the analysts that named it on a finding, where any did,
            # since the run's corroboration record lists them as its sources.
            on_findings = info.get("finding_named_by") or []
            notes.append(
                judge_and_findings_note(on_findings) if on_findings else JUDGE_ONLY_TECHNIQUE_MARKER
            )
        if info.get("failed_only") and all(info["failed_only"]):
            # Every analyst claim naming it cites only calls that failed or
            # were not made. Published all the same: the analyst decided; the
            # row says so, and which of the two they were.
            notes.append(failed_calls_marker(info.get("calls_not_made") or []))
        retried = info.get("retry_unbacked") or []
        if retried and all(r is not None for r in retried):
            # Every analyst claim naming it was added by a tool-less retry and
            # cites nothing its analyst's own calls read. Published all the
            # same: the analyst decided; the row says so.
            notes.append(retry_added_marker(min(retried)))
        carried = info.get("carried") or []
        if carried and all(isinstance(r, int) for r, _beside, _contested in carried):
            # Every analyst claim naming it stands only because a revision
            # carried it forward unwritten, or beside a later wording that
            # names no such technique. Published all the same; the row says so.
            # Which claim is the later wording stands with the statement
            # itself; where one claim has none, the row speaks of those.
            alone = [since for since, beside, _contested in carried if not beside]
            contested = dict.fromkeys(
                line for _since, beside, lines in carried if not beside for line in lines
            )
            notes.append(
                carried_marker(min(alone), list(contested), named="a claim it rests on")
                if alone
                else EARLIER_WORDING_ONLY_NOTE
            )
        if tid.upper() in earlier and _no_source_of_this_run(row, bool(rows)):
            # An earlier run on this sample also reported it, and nothing of
            # this run stands behind it. Published by the same rules as any
            # technique: the earlier run is a fact beside the row, never a
            # reason to publish or to withhold.
            notes.append(EARLIER_RUN_UNSUPPORTED_NOTE)
        if tid.upper() in similar and _no_source_of_this_run(row, bool(rows)):
            # A similar case of another sample the judge was shown carried it,
            # and nothing of this run stands behind it. The same rule as the
            # earlier run: a fact beside the row, never a reason either way.
            notes.append(SIMILAR_CASE_UNSUPPORTED_NOTE)
        if foreign and not not_published:
            notes.append(foreign)
        # The row it names, and whether a later part of the answer says otherwise.
        beside: list[str] = []
        if decided is not None and decided.evidence_id and not decided.declined_by_check:
            beside.append(judge_row_note(decided.evidence_id, decided.check_finding))
        if review is not None and tid in review.contradicted:
            beside.append(JUDGE_CONTRADICTED_NOTE)
        if decided is not None and decided.decision == "map":
            notes.extend(beside)
        if decided is not None and decided.decision == "keep":
            notes.append(judge_kept_note(decided.reason))
            notes.extend(beside)
        elif asked and decided is None and not not_published:
            notes.extend([JUDGE_ANSWER_UNREAD_NOTE] if unread else [])
            notes.append(JUDGE_UNCONFIRMED_TECHNIQUE_MARKER)
        if benign:
            # Decided after the notes, so the cell's notes are the ones the
            # evidence gives it under any verdict.
            not_published = benign_technique_reason(
                not_published,
                f"{_JUDGE_KEPT_IT} ({decided.reason.strip()})"
                if decided is not None and decided.decision == "keep" and decided.reason.strip()
                else "",
                f"{_JUDGE_DESCRIBED_IT}: {described[tid]}" if described.get(tid) else "",
            )
        cells.append(
            CapabilityCell(
                tactic=tactic_id or "TA0000",
                tactic_name=tactic_name or "Unknown",
                technique_id=tid,
                technique_name=name,
                # Every statement whole: the matrix may wrap, never cut.
                evidence=list(evidence),
                confidence=confidence,
                confidence_source=stated_by,
                contributing_layers=layers,
                technique_id_valid=valid,
                platforms=platforms,
                domain=domain,
                not_published=not_published,
                note=CAPABILITY_NOTE_JOINER.join(notes),
                # Each analyst statement naming it, verbatim, by analyst: what
                # the analysts said is theirs to weigh, never classified here.
                statements=[
                    *(f"{said.layer}: {said.printed}" for said in statements if said.text),
                    *(
                        f"{said.layer}: {said.printed} ({retry_added_marker(round_)})"
                        for said, round_ in info.get("retry_statements") or []
                        if said.text
                    ),
                ],
                independent_layers=independent,
                identical_statements=identical,
                evidence_roots=list(counted.roots),
                roots_not_read=list(counted.not_read),
                sources=held,
                absence_sources=absent,
                evidence_ids=evidence_ids,
                independent_sources=int(row.get("independent_sources", 0) or 0),
                is_corroborated=corroborated,
                source_kinds=dict(row.get("source_kinds") or {}),
                support=support,
                unplaced_sources=list(row.get("unplaced_sources") or []),
                shown_in=list(row.get("shown_in") or []),
                judge_row=decided.row.strip()
                if decided is not None
                and (decided.decision in ("keep", "map") or decided.declined_by_check)
                else "",
            )
        )
        if not_published:
            logger.info(
                "capability_matrix: %s stays in the matrix marked and out of the published "
                "technique list; %s.",
                tid,
                not_published,
            )
            continue
        observed: list[str] = []
        if ledger and row.get("asserted_by") and not row.get("claimed_by"):
            acts = acts or SampleActs(ledger)
            own = info.get("said") or ()
            denied = {str(one).lower() for _text, _ids, out in own for one in out}
            apart = {*(row.get("sources") or ()), *absent, *denied}
            observed = acts.shown(
                [text for text, _ids, _out in own], [e for e in evidence_ids if e not in apart]
            )
        mappings.append(
            TTPMapping(
                technique_id=tid,
                technique_name=name,
                tactic=tactic_id,
                tactic_name=tactic_name,
                evidence_quotes=list(evidence),
                confidence=confidence,
                contributing_layers=layers,
                is_corroborated=corroborated,
                technique_id_valid=valid,
                independent_layers=independent,
                identical_statements=identical,
                evidence_roots=list(counted.roots),
                roots_not_read=list(counted.not_read),
                sources=held,
                absence_sources=absent,
                evidence_ids=evidence_ids,
                independent_sources=int(row.get("independent_sources", 0) or 0),
                source_kinds=dict(row.get("source_kinds") or {}),
                support=support,
                unplaced_sources=list(row.get("unplaced_sources") or []),
                shown_in=list(row.get("shown_in") or []),
                observed_entries=observed,
                retry_only_layers=retry_only,
            )
        )

    cells.sort(key=lambda c: -1.0 if c.confidence is None else c.confidence, reverse=True)
    mappings.sort(key=lambda m: -1.0 if m.confidence is None else m.confidence, reverse=True)
    # One name per tactic in one report, also where an id of an older release
    # brings that release's name.
    written = _written_tactic_names(cells)
    published: list[CapabilityCell | TTPMapping] = [*cells, *mappings]
    for named in published:
        named.tactic_name = written.get(named.tactic, named.tactic_name)
    logger.info("capability_matrix: %d cells, %d ttp mappings", len(cells), len(mappings))
    return cells, mappings


def _corroboration_rows(
    isr_reports: dict[str, Any] | None, ledger: Sequence[Any] | None
) -> dict[str, dict[str, Any]]:
    """The run's corroboration rows (``validation.corroboration``), or none. Never raises.

    The same rows the judge's count and the run summary read, so the matrix
    and the judge decide corroboration from one record.
    """
    if not ledger:
        return {}
    try:
        from malspark.pipeline.validation import corroboration

        return corroboration(isr_reports, ledger)
    except Exception as exc:  # noqa: BLE001 — a fact not read is no fact stated
        logger.warning("capability_matrix: the corroboration rows were not read (%s)", exc)
        return {}


# Written on a row whose corroboration is counted from the analysts' statements
# because the run's corroboration record held nothing for it.
CORROBORATION_NOT_READ_NOTE = (
    "corroboration record unavailable for this technique; counted from the "
    "analysts' independent statements only"
)

NO_CORROBORATION_ROW_NOTE = (
    "no corroboration row for this technique; counted from the analysts' independent "
    "statements only"
)

# The note on a technique every claim of which stands beside a later wording that
# does not name it.
EARLIER_WORDING_ONLY_NOTE = "only an earlier wording of a claim names it"

# What the judge is called in ``contributing_layers``. It is listed, because a
# technique the judge named and no analyst claimed should say where it came
# from — but it is left out of the corroboration count: the judge read the
# analysts rather than the sample, so counting it would turn one analyst's
# claim into two agreeing sources.
_JUDGE_SOURCE = "judge"
# The layer name the judge contributes under, for renderers that count analyst layers.
JUDGE_SOURCE = _JUDGE_SOURCE


def normalised_statement(text: str) -> str:
    """A statement as it is compared for repetition: case, markup and punctuation out."""
    return " ".join(re.sub(r"[^a-z0-9]+", " ", str(text or "").lower()).split())


# The share of the shorter statement's words the longer one has to hold for the
# two to count once (the overlap coefficient over their normalised word sets).
# A copy cut short, or with a word put in or taken out, holds all or nearly all
# of them; two analysts reading one tool's output in their own words hold far
# fewer.
REPEATED_WORDS_SHARE = 0.9


def repeats(later: str, earlier: str) -> bool:
    """Whether two normalised statements are one statement written twice.

    The same text; one inside the other, word for word; or the overlap
    coefficient over their word sets, ``|A∩B| / min(|A|, |B|)``, at least
    :data:`REPEATED_WORDS_SHARE`.
    """
    if later == earlier:
        return True
    short, long = sorted((later, earlier), key=len)
    if f" {short} " in f" {long} ":
        return True
    a, b = set(later.split()), set(earlier.split())
    if not a or not b:
        return False
    return len(a & b) / min(len(a), len(b)) >= REPEATED_WORDS_SHARE


def _words_missing_at_most(count: int) -> int:
    """How many of ``count`` words a statement that repeats another of as many may lack."""
    missing = int(count * (1 - REPEATED_WORDS_SHARE)) + 1
    while (count - missing) / count < REPEATED_WORDS_SHARE:
        missing -= 1
    return missing


class _KeptStatements:
    """The statements kept so far, asked whether another :func:`repeats` one of them.

    Two statements repeat each other where the shorter one (by its distinct
    words) lacks at most a tenth of its words in the other, a statement inside
    another word for word included. So of any few more of its words than that
    the other holds at least one, and a statement is compared only with those
    that hold one of its rarest words, or whose rarest it holds. The answer is
    the one a comparison with each gives.
    """

    def __init__(self, statements: Iterable[str]) -> None:
        self._held_by: Counter[str] = Counter()
        for text in statements:
            self._held_by.update(set(text.split()))
        self._kept: list[frozenset[str]] = []
        self._same: set[frozenset[str]] = set()
        # The kept statements by each word they hold, and by each of their rarest.
        self._by_word: dict[str, list[int]] = defaultdict(list)
        self._by_rarest: dict[str, list[int]] = defaultdict(list)

    def _rarest(self, words: frozenset[str]) -> list[str]:
        ranked = sorted(words, key=lambda word: (self._held_by[word], word))
        return ranked[: _words_missing_at_most(len(words)) + 1]

    def keep_unless_repeated(self, text: str) -> bool:
        """Whether ``text`` repeats no kept statement; it is then kept too."""
        words = frozenset(text.split())
        if words in self._same:
            return False
        rarest = self._rarest(words)
        near = {at for word in rarest for at in self._by_word.get(word, ())}
        near.update(at for word in words for at in self._by_rarest.get(word, ()))
        for at in near:
            other = self._kept[at]
            if len(words & other) / min(len(words), len(other)) >= REPEATED_WORDS_SHARE:
                return False
        at = len(self._kept)
        self._kept.append(words)
        self._same.add(words)
        for word in words:
            self._by_word[word].append(at)
        for word in rarest:
            self._by_rarest[word].append(at)
        return True


def independent_statements(statements: Sequence[tuple[str, str]]) -> tuple[list[str], int]:
    """The layers that said something of their own, and how many statements repeated one.

    ``statements`` is ``(layer, text)`` in the order the layers wrote them.
    A repeat is the shorter statement of a pair: the statements are read
    longest first (normalised word count, then normalised text, then layer, so
    the order depends on what was written and not on who was read first), and
    each is
    compared by its normalised text (:func:`normalised_statement`) with the
    ones already kept. One that :func:`repeats` a kept statement is counted as
    identical or near-identical and credits nobody; every other is kept and
    credits its layer. Each group of repeats is so credited to the layer of
    its longest statement (the same text from two layers credits the first
    layer by name), and a short statement read first can no longer absorb two
    longer ones that share only its words. The count, the credited layers and
    the repeats are a function of the set of statements alone, a chain of
    equal-length near-copies included. The credited layers are
    returned in the order they first wrote. The judge is not a layer here: it
    read the analysts. A statement is compared with the kept ones that share a
    rare word with it (:class:`_KeptStatements`), so many statements that each
    name something of their own cost time in step with their number.
    """
    written = [
        (index, str(layer), key)
        for index, (layer, text) in enumerate(statements)
        if str(layer) != _JUDGE_SOURCE and (key := normalised_statement(text))
    ]
    kept = _KeptStatements(key for _index, _layer, key in written)
    credited: set[str] = set()
    identical = 0
    for _index, layer, key in sorted(
        written, key=lambda row: (-len(row[2].split()), row[2], row[1])
    ):
        if not kept.keep_unless_repeated(key):
            identical += 1
            continue
        credited.add(layer)
    order = list(dict.fromkeys(layer for _index, layer, _key in written))
    return [layer for layer in order if layer in credited], identical


# Why an id that reached the report on a finding alone is not published. A
# claim is questioned in its analyst's own loop — its technique id is asked
# whether the catalogue has it, whether the sample's domain can host it and
# whether any evidence grounds it, and the analyst is shown the answer and
# given a turn. A finding's ``technique_ids`` are read by the corroboration
# metric and the report's Findings table and by nothing that asks a question,
# so a finding citing no evidence at all and carrying no confidence would
# otherwise publish a technique. It is printed everywhere, with this beside it,
# and published nowhere.
FINDING_ONLY_REASON = (
    "it was named on a finding rather than on a claim, so no check asked what evidence holds it up"
)

# Beside a published technique whose statements cite nothing of the run, where a
# sandbox signature of the sample's own processes tags it.
TAGGED_BY_A_SIGNATURE_NOTE = (
    "no statement naming it cites an entry that shows it; the ones named hold the sandbox "
    "signatures that tag it"
)

# Beside one the judge's description of which cites the entries itself.
CITED_BY_THE_JUDGE_NOTE = (
    "no statement of an analyst cites an entry that shows it; the ones named are those the "
    "judge's description of it cites"
)


# Why no technique is published under a Benign verdict: a capability named in the
# run is kept with its reason, and the verdict says the sample was not seen using it
# as malware does. Worded for every layout, the ones that print no matrix among them.
# The cell keeps every statement, and the judge's own words about the technique follow
# this reason whole.
BENIGN_TECHNIQUE_REASON = (
    "the verdict is Benign: a capability named in this run is not published as the "
    "sample's behaviour"
)


# How the judge's own words about a technique open after that reason.
_JUDGE_KEPT_IT = "the judge kept it when asked"
_JUDGE_DESCRIBED_IT = "the judge described it"


def benign_technique_reason(*said: str) -> str:
    """The Benign verdict's reason for a cell, then each of ``said`` that is not empty, whole."""
    return "; ".join([BENIGN_TECHNIQUE_REASON, *(text for text in said if text)])


def only_the_verdict_withholds(not_published: str) -> bool:
    """Whether a cell is unpublished for the Benign verdict alone (:func:`benign_technique_reason`).

    The capability is then one the run stands by: nothing dropped it, and what
    follows the verdict's reason, if anything, is the judge keeping or
    describing it.
    """
    said = str(not_published or "").strip()
    if not said.startswith(BENIGN_TECHNIQUE_REASON):
        return False
    after = said.removeprefix(BENIGN_TECHNIQUE_REASON).removeprefix("; ")
    return not after or after.startswith((_JUDGE_KEPT_IT, _JUDGE_DESCRIBED_IT))


# The note on a technique an earlier run on this sample also reported when no
# source of this run stands behind it. A note, not a reason: the earlier run
# was shown as a hypothesis (``long_term_memory.earlier_run_block``), and the
# publish rules read this run alone, so the published set is the one a run
# without the earlier run would publish.
EARLIER_RUN_UNSUPPORTED_NOTE = (
    "an earlier run on this sample also reported it; no source of this run stands behind it"
)


def earlier_run_techniques(stix_output: dict[str, Any] | None) -> set[str]:
    """The techniques the earlier run on this sample reported, from the bundle's record.

    Empty for a bundle with no record (no earlier run, memory off, a stored
    run from before the record) and for one that cannot be read.
    """
    raw = (stix_output or {}).get(EARLIER_RUN_PROPERTY)
    techniques = (
        raw.get("techniques") if isinstance(raw, dict) else getattr(raw, "techniques", None)
    )
    if not isinstance(techniques, list):
        return set()
    return {str(tid or "").strip().upper() for tid in techniques if str(tid or "").strip()}


# The note on a technique a similar case of another sample also carried when
# no source of this run stands behind it. A note, not a reason: the judge was
# shown the case as a weighted prior (``judge_agent.JudgeAgent._memory_block``),
# and the publish rules read this run alone, so the published set is the one a
# run without the similar cases would publish.
SIMILAR_CASE_UNSUPPORTED_NOTE = (
    "a similar case from another sample also reported it; no source of this run stands behind it"
)


def similar_case_techniques(stix_output: dict[str, Any] | None) -> set[str]:
    """The techniques of the similar cases the judge was shown, from the bundle's record.

    Empty for a bundle with no record (no similar case, memory off, a stored
    run from before the record) and for one that cannot be read.
    """
    raw = (stix_output or {}).get(SIMILAR_CASES_PROPERTY)
    cases = raw.get("cases") if isinstance(raw, dict) else getattr(raw, "cases", None)
    if not isinstance(cases, list):
        return set()
    out: set[str] = set()
    for case in cases:
        techniques = (
            case.get("techniques") if isinstance(case, dict) else getattr(case, "techniques", None)
        )
        if isinstance(techniques, list):
            out |= {str(tid or "").strip().upper() for tid in techniques if str(tid or "").strip()}
    return out


def _no_source_of_this_run(row: dict[str, Any], read: bool) -> bool:
    """Whether the run's corroboration record says no independent source stands behind it.

    ``independent_sources`` 0 on a row read with its sources: a citation
    placed nowhere, a reference lookup and an external assessment of the whole
    file stand behind no fact about it (``evidence_roots.summary_of_sources``).
    A record that was read and holds no row for it says the same. Without the
    record nothing is said.
    """
    if "sources" in row:
        return int(row.get("independent_sources") or 0) == 0
    return read


def _out_of_scope(
    ids: list[str], sample: dict[str, Any] | None, *, stated: bool = False
) -> dict[str, str]:
    """Per technique the sample cannot host, why — in the check's own words.

    The same function the analyst loop and the judge's bundle check ask
    (``pipeline.validation.platform_mismatch_message``), over the same
    catalogue, so the sentence the report carries is the one the producer was
    shown. It runs here rather than reading the surviving violations back
    because this is after the feedback turn by construction: a technique the
    retry replaced is not in the matrix to be asked about. ``stated`` gives the
    finding alone, without what the producer was asked to write instead.

    Never raises, and answers nothing for a sample whose platform is unknown or
    cross-domain — the check falls open, so a question nobody can answer is not
    counted as a mismatch.
    """
    if not sample:
        return {}
    try:
        from malspark.pipeline.validation import (
            expected_technique_scope,
            platform_mismatch_fact,
            platform_mismatch_message,
        )
        from malspark.tools import knowledge
    except Exception as exc:  # noqa: BLE001 — a knowledge lookup degrades, never raises
        logger.debug("capability_matrix: the platform check is unavailable (%s)", exc)
        return {}
    scope = expected_technique_scope(sample)
    if scope[0] is None:
        return {}
    found: dict[str, str] = {}
    for tid in ids:
        try:
            if stated:
                fact = platform_mismatch_fact(tid, knowledge, scope)
                message = f"the technique {fact}" if fact else ""
            else:
                message = platform_mismatch_message(tid, knowledge, scope)
        except Exception as exc:  # noqa: BLE001 — an unanswered lookup is no mismatch
            logger.debug("capability_matrix: no platform answer for %s (%s)", tid, exc)
            continue
        if message:
            found[tid] = " ".join(message.split())
    return found


def _catalogue_scope(technique_id: str) -> tuple[str, list[str]]:
    """``(domain, platforms)`` the catalogue declares for the id; empty when it cannot say.

    The FP linter's platform check reads these off the cell. Never raises:
    a catalogue that cannot be read leaves the cell without a scope, which
    the linter reads as nothing to check rather than as a mismatch.
    """
    try:
        from malspark.tools import knowledge

        answer = knowledge.attck_lookup(technique_id)
    except Exception as exc:  # noqa: BLE001 — a knowledge lookup degrades, never raises
        logger.debug("capability_matrix: no catalogue scope for %s (%s)", technique_id, exc)
        return "", []
    if not isinstance(answer, dict):
        return "", []
    return (
        str(answer.get("domain") or ""),
        [str(p) for p in (answer.get("platforms") or []) if str(p).strip()],
    )


def _unknown_to_the_catalogue(ids: list[str]) -> set[str]:
    """Which of ``ids`` the ATT&CK catalogue has no entry for.

    The judge's ids go through the same check the analysts' do
    (``pipeline.validation.unknown_technique_ids``), and for the same reason: an
    id nothing can resolve is the producer's answer either way, and the report
    marks it rather than deleting it. Without this a judge that emitted
    ``T0000`` reached the matrix unmarked while an analyst that did the same was
    labelled — one rule for the model that had the last word.

    Never raises. An unreachable catalogue marks nothing rather than marking
    everything, and records nothing here: ``run_summary.validation.not_run``
    is written by the analyst loop and the judge node, which are the two
    places a check that did not run is a fact about the run.
    """
    try:
        from malspark.pipeline.validation import unknown_technique_ids
        from malspark.tools import knowledge
    except Exception as exc:  # noqa: BLE001 — a knowledge lookup degrades, never raises
        logger.debug("capability_matrix: the ATT&CK check is unavailable (%s)", exc)
        return set()
    return unknown_technique_ids(ids, knowledge)


def _collect_techniques(
    stix_output: dict[str, Any] | None,
    isr_reports: dict[str, Any] | None,
    ledger: Sequence[Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Merge the judge's technique list and the analysts' claims, by technique.

    Each row collects what every source said — the evidence quotes, the source
    names, and every confidence — without deciding anything. The caller reduces
    the confidences to one number, once.

    A claim a tool-less retry added that cites nothing its own analyst's
    tools read (``validation.retry_claim_unbacked`` over ``ledger``) is
    collected like any claim, but its statement is not one the row counts
    independent layers or evidence roots over: the row reads the same answers
    corroboration reads (``validation.tool_backed_answers``).
    """
    from malspark.pipeline.validation import retry_claim_unbacked

    techniques: dict[str, dict[str, Any]] = {}

    def _row(tid: str) -> dict[str, Any]:
        # ``confidences`` is every number a source put on this technique, kept
        # as a list rather than folded into a running maximum. The projection
        # takes the max once, where a reader can see it happen; a row that
        # rewrites its own ``confidence`` key as it goes reads like the thing
        # this phase removed even when it is only accumulating.
        # ``claimed`` is whether any producer put this id somewhere a check
        # was asked about it: a judge attack-pattern, a judge relationship, an
        # analyst claim. A finding's technique ids reach the report through a
        # path no check has ever seen, so they leave this false and the caller
        # marks the row unpublished.
        # ``stated_by`` names the producer of each confidence, index for index.
        return techniques.setdefault(
            tid,
            {
                "evidence": [],
                "confidences": [],
                "stated_by": [],
                "layers": [],
                "valid": True,
                "claimed": False,
            },
        )

    # 1. The judge's bundle. An attack-pattern says the technique is in the
    # verdict; a relationship's annotation says how sure the judge was. Its ids
    # are checked against the catalogue here, the
    # same way an analyst's were checked in the analyst's own loop.
    judge_ids = _judge_technique_ids(stix_output)
    judge_relationships = _judge_relationship_rows(stix_output)
    unknown = _unknown_to_the_catalogue(judge_ids + [tid for tid, _c in judge_relationships])
    # A bundle this pipeline built because the judge's answer was not one names
    # no technique of the judge's: its attack-patterns are the analysts'
    # claims, carried over, and the analysts are credited below. Crediting the
    # judge there named a source that said nothing.
    judge_spoke = not (stix_output or {}).get("x_malspark_fallback_verdict")
    for tid in judge_ids:
        row = _row(tid)
        row["claimed"] = True
        row["judge_named"] = row.get("judge_named", False) or judge_spoke
        if tid in unknown:
            row["valid"] = False
        # The judge is credited as the source. Without it an attack-pattern the
        # judge emitted with no matching relationship carries no confidence, no
        # evidence and no source, and the zero-signal guard below drops it — so
        # a technique the verdict names would be missing from the report the
        # verdict is printed in, marked or not.
        if judge_spoke and _JUDGE_SOURCE not in row["layers"]:
            row["layers"].append(_JUDGE_SOURCE)
    for tid, confidence in judge_relationships:
        row = _row(tid)
        row["claimed"] = True
        row["judge_named"] = row.get("judge_named", False) or judge_spoke
        if tid in unknown:
            row["valid"] = False
        if confidence is not None:
            row["confidences"].append(confidence)
            row["stated_by"].append("the judge")
        # The relationship is the judge's statement, so the judge is its
        # source. The agents it credits are the judge's words about the
        # evidence and stay on the relationship as written; a layer is a source
        # that named the technique itself, and one analyst's claim credited by
        # the judge to two analysts is still one claim.
        if judge_spoke and _JUDGE_SOURCE not in row["layers"]:
            row["layers"].append(_JUDGE_SOURCE)

    # 2. ISR claims. The analysts carry the evidence quotes and the techniques
    # the judge did not name.
    if isr_reports:
        for agent_name, isr in isr_reports.items():
            for claim in getattr(isr, "claims", None) or []:
                claim_tid = getattr(claim, "technique_id", None)
                if not claim_tid or says_no_technique(claim_tid):
                    continue
                row = _row(str(claim_tid))
                # The same id on a claim and on a finding is judged as the
                # claim's: it was asked the questions, and the finding is a
                # second mention of an answer that already stands.
                row["claimed"] = True
                row["analyst_claimed"] = True
                # Whether each claim naming it reads as absence and was kept
                # when asked: a note on the row, and nothing else.
                row.setdefault("noted", []).append(
                    bool(getattr(claim, "kept_after_absence_question", False))
                )
                # Whether each claim naming it cites only tool calls that
                # failed: a note on the row, and nothing else.
                row.setdefault("failed_only", []).append(
                    bool(getattr(claim, "cites_only_failed_calls", False))
                )
                row.setdefault("calls_not_made", []).append(
                    str(getattr(claim, "cited_calls_not_made", "") or "")
                )
                # Whether each claim naming it is one a tool-less retry added
                # that nothing of its analyst's own calls backs, with its
                # round: a note on the row, and not an independent layer.
                agent = str(getattr(isr, "agent_id", "") or agent_name)
                unbacked = retry_claim_unbacked(claim, agent, ledger)
                row.setdefault("retry_unbacked", []).append(
                    getattr(claim, "added_by_retry_in_round", None) if unbacked else None
                )
                # The round from which a revision carried each claim naming it
                # forward unwritten, or ``None``, with the lines of the debate
                # that name it: a note on the row.
                row.setdefault("carried", []).append(
                    (
                        getattr(claim, "carried_since_round", None),
                        str(getattr(claim, "carried_beside", "") or ""),
                        tuple(getattr(claim, "carried_contested_by", None) or ()),
                    )
                )
                # An id the catalogue does not have stays in the matrix and is
                # marked. Dropping it deleted the analyst's answer from the one
                # surface a reader looks at, which is the behaviour this whole
                # phase replaced; the marker is how a reader learns instead.
                if not getattr(claim, "technique_id_valid", True):
                    row["valid"] = False
                row["confidences"].append(float(getattr(claim, "confidence", 0.0) or 0.0))
                layer = getattr(isr, "domain", None) or agent_name or "agent"
                row["stated_by"].append(f"the {layer} analyst")
                if layer and str(layer) not in row["layers"]:
                    row["layers"].append(str(layer))
                quote = getattr(claim, "claim", None) or getattr(claim, "evidence_ref", None) or ""
                if quote and beside_note(claim):
                    # An earlier wording stands after the statements in force,
                    # with its note: the row's own statement is the later one.
                    row.setdefault("earlier", []).append(with_beside_note(str(quote), claim))
                elif quote and quote not in row["evidence"]:
                    row["evidence"].append(str(quote))
                if _stands_for_its_technique(claim):
                    row.setdefault("said", []).append(_claim_statement("", claim)[1])
                if not unbacked:
                    statement, cited = _claim_statement(str(layer), claim)
                    row.setdefault("statements", []).append(statement)
                    row.setdefault("cited", []).append(cited)
                    row.setdefault("backed_layers", set()).add(str(layer))
                else:
                    # Still listed among the row's statements, with its note;
                    # never counted as a layer's own statement.
                    statement, _cited = _claim_statement(str(layer), claim)
                    row.setdefault("retry_statements", []).append(
                        (statement, claim.added_by_retry_in_round)
                    )
            # 3. The findings' own technique ids. An ISR carries ids in two
            # places, and this was the one no check ever saw: the report's
            # Findings table and the corroboration metric are both built from
            # it, so a run whose final claims carried no id at all still
            # printed three enterprise-only techniques on an Android sample
            # with nothing saying they were not published. Collected here, they
            # are asked the domain question and the catalogue question with
            # every other id. What they are not asked is what a claim is asked
            # in its analyst's own loop — whether any evidence grounds them —
            # so an id that arrived here and nowhere else is printed as claimed
            # and published nowhere; see ``FINDING_ONLY_REASON``.
            for finding in getattr(isr, "findings", None) or []:
                stated = getattr(finding, "confidence", None)
                layer = getattr(isr, "domain", None) or agent_name or "agent"
                for raw in getattr(finding, "technique_ids", None) or []:
                    tid = str(raw or "").strip().upper()
                    if not tid or says_no_technique(tid):
                        continue
                    row = _row(tid)
                    # A finding with no number adds none, and names no one
                    # as its producer: the two lists stay index for index.
                    if isinstance(stated, int | float):
                        row["confidences"].append(float(stated))
                        row["stated_by"].append(f"the {layer} analyst, on a finding")
                    if layer and str(layer) not in row["layers"]:
                        row["layers"].append(str(layer))
                    row.setdefault("backed_layers", set()).add(str(layer))
                    named_by = str(getattr(isr, "agent_id", "") or agent_name or "")
                    if named_by and named_by not in row.setdefault("finding_named_by", []):
                        row["finding_named_by"].append(named_by)
                    # A finding's title names it, and says nothing a second
                    # layer could confirm or a reader could take as the
                    # procedure: an analyst's one summary title was listed as a
                    # statement under five techniques. What the finding says
                    # is its detail.
                    detail = str(getattr(finding, "detail", "") or "").strip()
                    said, cited = _finding_statement(str(layer), finding)
                    if said is not None:
                        if detail not in row["evidence"]:
                            row["evidence"].append(detail)
                        row.setdefault("statements", []).append(said)
                    row.setdefault("cited", []).append(cited)
                    title = str(getattr(finding, "title", "") or "")
                    row.setdefault("said", []).append(
                        _citing(f"{title}\n{detail}", absences_of(finding) or frozenset())
                    )

    # 4. The techniques the judge mapped to ledger entries when asked after its
    # verdict: an id an agent checked or a tool named that nothing carried, a
    # map every check passed (``settle_mapped_techniques``). The judge states
    # it, as it states an attack-pattern, and the mapped entries are its
    # sources; its reason is the row's statement of what they show.
    for decision in mapped_decisions(technique_review(stix_output)):
        tid = decision.technique_id.strip().upper()
        if tid in techniques:
            continue
        row = _row(tid)
        row["claimed"] = True
        row["judge_named"] = True
        row["mapped_entries"] = [str(i).lower() for i in decision.evidence_ids]
        row["layers"].append(_JUDGE_SOURCE)
        if decision.reason.strip():
            row["evidence"].append(decision.reason.strip())
            row.setdefault("said", []).append(_citing(decision.reason))
    # 5. What the checks decided. A kept technique rests on the entry the
    # judge named a row of too; one the judge mapped and a check refused, on no
    # row that can show the act among them, stands in the matrix with why it is
    # not published, and is claimed by nobody.
    review = technique_review(stix_output)
    for kept in review.decisions if review is not None else []:
        tid = kept.technique_id.strip().upper()
        if tid in techniques and kept.decision == "keep" and kept.evidence_id:
            if not kept.declined_by_check:
                techniques[tid]["kept_entry"] = kept.evidence_id.lower()
        if tid in techniques and kept.decision == "keep" and not kept.declined_by_check:
            techniques[tid].setdefault("said", []).append(_citing(kept.reason))
    for refused in review.checked_decisions if review is not None else []:
        tid = refused.technique_id.strip().upper()
        if not refused.declined_by_check or tid in techniques:
            continue
        row = _row(tid)
        row["layers"].append(_JUDGE_SOURCE)
        row["mapped_entries"] = [str(i).lower() for i in refused.evidence_ids]
        if refused.reason.strip():
            row["evidence"].append(refused.reason.strip())
    for row in techniques.values():
        row["evidence"].extend(dict.fromkeys(row.pop("earlier", ())))

    # The catalogue question, asked of every id still standing. A claim was
    # asked it in the analyst's own loop and carries the answer; an id that
    # arrived on a finding was asked it nowhere, and one catalogue giving one
    # answer is the point.
    standing = [tid for tid, row in techniques.items() if row.get("valid", True)]
    for tid in _unknown_to_the_catalogue(standing):
        techniques[tid]["valid"] = False

    return techniques


def _technique_evidence(
    info: dict[str, Any], held: Sequence[str], entry_order: dict[str, int] | None
) -> list[str]:
    """The technique's evidence every surface prints: the entries its statements cite.

    The statements that name the technique are the analysts' claims and
    findings, a map the judge made, and an asserting tool's own entry; their
    entries are its sources (``held``), the map's entries, the one a keep names
    a row of and those the statements cite, each once. With a ledger, only the
    entries the run issued (``entry_order``, which leaves out an entry that only
    looked the catalogue up), in ledger order; without one, the ids as the
    statements cite them, in that order.
    """
    wanted = [
        *held,
        *(info.get("mapped_entries") or ()),
        str(info.get("kept_entry") or ""),
        *(eid for _text, ids, _absent in info.get("cited") or () for eid in ids),
    ]
    ids = list(
        dict.fromkeys(
            str(raw).strip().lower() for raw in wanted if ENTRY_ID_RE.fullmatch(str(raw).strip())
        )
    )
    if entry_order is None:
        return ids
    return sorted((eid for eid in ids if eid in entry_order), key=entry_order.__getitem__)


def _entry_id(entry: Any) -> str:
    written = getattr(entry, "id", None) or getattr(entry, "entry_id", None) or ""
    return str(written).strip().lower()


class _Found(NamedTuple):
    """What was found for a technique whose statements cite nothing that shows it: entries,
    sandbox items, and the note saying how."""

    entries: Sequence[str] = ()
    items: Sequence[str] = ()
    note: str = ""


def _citing(
    text: str, denied: Collection[str] = frozenset()
) -> tuple[str, list[str], Collection[str]]:
    """A text with the entries and, in brackets, the sandbox items it cites, and those of
    them its author states it cites for an absence."""
    return text, [*sorted(entry_ids_in(text)), *cited_item_ids(text)], denied


def _stands_for_its_technique(claim: Any) -> bool:
    """Whether the record leaves a claim standing for the technique it carries.

    Not where a later wording of it stands, nor where it reads as absence and its analyst
    kept the id when asked. A mediator's ruling is not read: its line names the claims on
    both of its sides, and no field says on which this one is.
    """
    return not (beside_note(claim) or getattr(claim, "kept_after_absence_question", False))


def _looked_up(
    technique_id: str,
    info: Mapping[str, Any],
    described: str,
    ledger: Sequence[Any],
    absent: Collection[str],
) -> _Found:
    """What the run holds for a technique whose statements cite nothing that shows it.

    Asked in this order, the first that finds any decides: the ids its own statements
    write anywhere, then those the judge's description of it writes; the sandbox signatures
    of the sample's process tree that tag it. No id is read from a statement on another
    technique, and no entry is searched for by a statement's words. An id cited for an
    absence, by the statement or by the run's record (``absent``), and a failed call are
    never found.
    """
    from malspark.analysis.sandbox_sections import item_index_of
    from malspark.pipeline.validation import _cited_for_an_absence
    from malspark.reporting.detonation_marks import entries_tagging

    out = {str(one).strip().lower() for one in absent}
    order = {
        _entry_id(entry): at
        for at, entry in enumerate(ledger)
        if getattr(entry, "ok", True) is not False
    }

    def kept(ids: Iterable[str]) -> list[str]:
        held = {str(one).strip().lower() for one in ids} - out
        return sorted((one for one in held if one in order), key=order.__getitem__)

    own = info.get("said") or ()
    for statements, note in ((own, ""), ([_citing(described)], CITED_BY_THE_JUDGE_NOTE)):
        cited = [
            one
            for text, ids, denied in statements
            for one in ids
            if one not in denied and not _cited_for_an_absence(text, one)
        ]
        entries = kept(cited)
        items = [one for one in dict.fromkeys(cited) if one not in out | order.keys()]
        index = item_index_of(ledger) if items else None
        items = [one for one in items if index is not None and index.known(one)]
        if entries or items:
            return _Found(entries, items, note)
    if tagged := kept(entries_tagging(technique_id, ledger)):
        return _Found(tagged, note=TAGGED_BY_A_SIGNATURE_NOTE)
    return _Found()


class _Statement(NamedTuple):
    """One statement naming a technique: who made it, its words, and its words as printed.

    ``printed`` carries the note of the claim it was read from
    (``isr_models.with_beside_note``), so the note stands with that claim's
    words and with no other's that are the same.
    """

    layer: str
    text: str
    printed: str


# What a statement cites: the text read for its evidence roots, the ids it cites, and those
# of them its analyst says it cites for an absence (``analysis.stated_absence``).
Cited = tuple[str, list[str], frozenset[str]]


def _claim_statement(layer: str, claim: Any) -> tuple[_Statement, Cited]:
    """A claim's statement and what it cites (:data:`Cited`).

    The text read for its evidence roots is the claim's statement and its
    evidence line together, and the ids are the ones either writes.
    """
    quote = getattr(claim, "claim", None) or getattr(claim, "evidence_ref", None) or ""
    ref = getattr(claim, "evidence_ref", "") or ""
    said = f"{getattr(claim, 'claim', '') or ''} {ref}"
    from malspark.analysis.sandbox_sections import item_ids_in

    statement = _Statement(layer, str(quote), with_beside_note(str(quote), claim))
    cited = [*sorted(entry_ids_in(said)), *item_ids_in(ref)]
    return statement, (said, cited, absences_of(claim) or frozenset())


def _finding_statement(layer: str, finding: Any) -> tuple[_Statement | None, Cited]:
    """A finding's statement (its detail, ``None`` without one) and what it cites."""
    detail = str(getattr(finding, "detail", "") or "").strip()
    cited = [str(i) for i in getattr(finding, "evidence_ids", None) or [] if i]
    title = str(getattr(finding, "title", "") or "")
    statement = _Statement(layer, detail, detail) if detail else None
    return statement, (f"{title} {detail}", cited, absences_of(finding) or frozenset())


def technique_statements(
    isr_reports: dict[str, Any] | None,
) -> dict[str, tuple[list[tuple[str, str]], list[Cited]]]:
    """Per technique id, its statements and what they cite, as the matrix reads them.

    ``{tid: (statements, cited)}``: the same lists, in the same order, the
    matrix row of the id counts its independent layers (``independent_statements``)
    and its evidence roots over, so a surface stating either states the row's.
    """
    out: dict[str, tuple[list[tuple[str, str]], list[Cited]]] = {}
    for agent_name, isr in (isr_reports or {}).items():
        layer = str(getattr(isr, "domain", None) or agent_name or "agent")
        for claim in getattr(isr, "claims", None) or []:
            claim_tid = getattr(claim, "technique_id", None)
            if not claim_tid or says_no_technique(claim_tid):
                continue
            statement, cited = _claim_statement(layer, claim)
            held = out.setdefault(str(claim_tid), ([], []))
            held[0].append((statement.layer, statement.text))
            held[1].append(cited)
        for finding in getattr(isr, "findings", None) or []:
            for raw in getattr(finding, "technique_ids", None) or []:
                tid = str(raw or "").strip().upper()
                if not tid or says_no_technique(tid):
                    continue
                said, cited = _finding_statement(layer, finding)
                held = out.setdefault(tid, ([], []))
                if said is not None:
                    held[0].append((said.layer, said.text))
                held[1].append(cited)
    return out


def _judge_objects(stix_output: dict[str, Any] | None) -> list[dict[str, Any]]:
    objects = (stix_output or {}).get("objects")
    return [obj for obj in objects if isinstance(obj, dict)] if isinstance(objects, list) else []


def _judge_technique_descriptions(stix_output: dict[str, Any] | None) -> dict[str, str]:
    """The description the judge's attack-pattern gives each technique it names, as written."""
    found: dict[str, str] = {}
    for obj in _judge_objects(stix_output):
        if obj.get("type") != "attack-pattern":
            continue
        tid = written_technique_id(obj)
        text = str(obj.get("description") or "").strip()
        if tid and text and tid not in found:
            found[tid] = text
    return found


def _judge_technique_ids(stix_output: dict[str, Any] | None) -> list[str]:
    """The technique ids the judge's attack-patterns name."""
    found: list[str] = []
    for obj in _judge_objects(stix_output):
        if obj.get("type") != "attack-pattern":
            continue
        # Only a reference filed under ATT&CK names a technique: a CAPEC
        # reference listed first was read as technique ``CAPEC-…``. The id is
        # read as written, so a misshapen one is a row marked invalid. A name
        # that opens with an id declares it too, as it does to the validator
        # and the export; a name that merely begins with a ``T`` declares none.
        tid = written_technique_id(obj)
        if tid and tid not in found:
            found.append(tid)
    return found


def unmapped_behaviours(stix_output: dict[str, Any] | None) -> list[str]:
    """What the judge named as an attack-pattern without naming a technique.

    The validator asks for the id once; an object that comes back without one
    still describes something the judge observed, and dropping it silently is
    how three of them reached one report's ``/mitre`` as techniques with an
    empty ``technique_id``. They are reported here instead, as behaviours,
    which is what they are — and they are not published as ATT&CK techniques
    on any surface.
    """
    names: list[str] = []
    for obj in _judge_objects(stix_output):
        if obj.get("type") != "attack-pattern":
            continue
        if written_technique_id(obj):
            # A technique the matrix reads (``_judge_technique_ids``), from its
            # reference or from an id its name opens with. "Token
            # Impersonation" opens with no id: it is a behaviour, listed here,
            # and not lost from both lists.
            continue
        name = str(obj.get("name") or "").strip()
        if name and name not in names:
            names.append(name)
    return names


def _judge_relationship_rows(
    stix_output: dict[str, Any] | None,
) -> list[tuple[str, float | None]]:
    """``(technique_id, the judge's confidence or None)`` per annotated relationship.

    The technique is the attack-pattern the relationship points at. It used to
    be read from ``x_malspark_technique_id`` alone, which the prompt never asks
    for and no stored judge relationship carried, so every number the judge put
    on a technique was dropped and a technique only the judge named was
    published at 0.0. The property still wins where it is written. ``None``
    where the judge wrote no number: an absent confidence is not a zero.
    """
    objects = _judge_objects(stix_output)
    technique_of: dict[str, str] = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        declared = written_technique_id(obj)
        if declared:
            technique_of[str(obj.get("id") or "")] = declared
    rows: list[tuple[str, float | None]] = []
    for obj in objects:
        if obj.get("type") != "relationship":
            continue
        written = obj.get("x_malspark_technique_id")
        tid = (
            written.strip().upper()
            if isinstance(written, str) and written.strip()
            else technique_of.get(str(obj.get("target_ref") or ""))
            or technique_of.get(str(obj.get("source_ref") or ""))
        )
        if not tid:
            continue
        # A number outside 0–1, or no number, is no number: the judge is asked
        # about it (``stix.annotation_out_of_schema``) and nothing here puts it
        # on the scale.
        rows.append((tid, stated_confidence(obj.get("x_malspark_confidence"))))
    return rows


def _resolve_technique_meta(tid: str) -> tuple[tuple[str, str], str]:
    """``((technique_name, tactic_slug), domain)`` for an id, from the vendored table.

    A name and a tactic are dictionary facts about an id, and the vendored
    table carries both; reading them from the ATT&CK index meant building the
    whole catalogue — a fifty-megabyte parse, and on a cold box a download —
    to render a heatmap row. Falls back to ``(tid, "")`` for an id the table
    does not have, as the index did.
    """
    try:
        from malspark.memory.attck_loader import technique_entry
    except Exception as exc:  # noqa: BLE001 — a catalogue lookup degrades, never raises
        logger.debug("capability_matrix: the technique table is unavailable (%s)", exc)
        return (tid, ""), ""
    entry = technique_entry(tid)
    if entry is None and "." in tid:
        # A sub-technique the table does not carry is described by its parent.
        entry = technique_entry(tid.split(".")[0])
    if entry is None:
        return (tid, ""), ""
    return (entry.name or tid, entry.tactics[0] if entry.tactics else ""), entry.domain


def _resolve_tactic(tactic_slug: str, domain: str = "") -> tuple[str, str]:
    """Resolve a kill-chain slug to ``(tactic_id, tactic_name)``.

    The vendored table's tactic catalogue answers, with the name that release
    gives the tactic. Falls back to the inlined ``_TACTIC_BY_SLUG`` table for a
    slug only an older release has, under that release's name, and when the
    vendored catalogue cannot be read.
    """
    if not tactic_slug:
        return "", ""
    try:
        from malspark.memory.attck_loader import tactic_entry

        tactic = tactic_entry(domain, tactic_slug)
    except Exception as exc:  # noqa: BLE001 — a catalogue lookup degrades, never raises
        logger.debug("capability_matrix: no tactic catalogue for %s (%s)", tactic_slug, exc)
        tactic = None
    if tactic is not None and tactic.tactic_id:
        return tactic.tactic_id, tactic.name or _TACTIC_NAME_BY_ID.get(tactic.tactic_id, "")
    return _TACTIC_BY_SLUG.get(tactic_slug, ("", tactic_slug))


@dataclass
class TechniqueQuestion:
    """One technique the judge is asked about after its verdict, with what names it.

    ``kind`` is ``claimed`` for a technique an analyst claimed that the judge's
    bundle does not carry, ``finding`` for one named only on a finding,
    ``undescribed`` for one the bundle carries that no claim naming it
    describes, and ``checked`` for one an agent's call arguments or a tool
    answer's declared technique field named that no final claim, finding or
    bundle object carries, and ``foreign`` for one the bundle carries that is
    asked about only for its ``foreign`` fact. Each mention is ``(agent, the claim's or the
    finding's text, its evidence ids)``, the text as the analyst wrote it.
    ``check`` is the ATT&CK check's finding when no claim naming the technique
    describes it (``validation.undescribed_technique_finding``), shown with the
    question, and ``""`` otherwise. ``roots`` is the layers that name it beside
    the distinct evidence roots their mentions cite (``analysis.evidence_roots``),
    when the question was built with the ledger, and ``""`` otherwise.
    ``checked`` is, for a ``checked`` question, each place the id was seen
    (``analysis.checked_techniques.CheckedMention``), and ``claim_entries``
    the entries each of those agents' final claims cite. ``foreign`` is the
    fact that only processes outside the sample's tree stand behind the
    technique (``extractors.foreign_techniques``), whatever the kind, and
    ``""`` otherwise. ``offered`` is the code read on the routines its claims
    and cited entries name that none of them cites
    (``extractors.act_rows.ReadCode``), when the question was built with the
    ledger. ``own_commands`` is the whole commands of the program's own code its claims
    speak of (``reporting.own_command_words.claimed_commands``).
    """

    technique_id: str
    kind: str
    mentions: list[tuple[str, str, list[str]]] = field(default_factory=list)
    check: str = ""
    roots: str = ""
    checked: list[tuple[str, str, str]] = field(default_factory=list)
    claim_entries: dict[str, list[str]] = field(default_factory=dict)
    foreign: str = ""
    offered: list[OfferedEntry] = field(default_factory=list)
    own_commands: list[str] = field(default_factory=list)


def technique_review(stix_output: dict[str, Any] | None) -> TechniqueReview | None:
    """The judge's answer about the techniques it was asked, from its bundle, or ``None``."""
    raw = (stix_output or {}).get(TECHNIQUE_REVIEW_PROPERTY)
    if raw is None:
        return None
    try:
        return raw if isinstance(raw, TechniqueReview) else TechniqueReview.model_validate(raw)
    except Exception as exc:  # noqa: BLE001 — an unreadable answer decides nothing
        logger.debug("capability_matrix: the judge's technique answer is unreadable (%s)", exc)
        return None


def bundle_technique_ids(stix_output: dict[str, Any] | None) -> set[str]:
    """Every technique id the judge's bundle carries, on an attack-pattern or an edge."""
    return {tid.upper() for tid in _judge_technique_ids(stix_output)} | {
        tid.upper() for tid, _c in _judge_relationship_rows(stix_output)
    }


def carried_technique_ids(
    stix_output: dict[str, Any] | None, isr_reports: dict[str, Any] | None
) -> set[str]:
    """Every technique id a final claim, a finding or the judge's bundle carries, upper-cased."""
    carried = bundle_technique_ids(stix_output)
    for isr in (isr_reports or {}).values():
        for claim in getattr(isr, "claims", None) or []:
            tid = str(getattr(claim, "technique_id", "") or "").strip().upper()
            if tid and not says_no_technique(tid):
                carried.add(tid)
        for finding in getattr(isr, "findings", None) or []:
            for raw in getattr(finding, "technique_ids", None) or []:
                tid = str(raw or "").strip().upper()
                if tid and not says_no_technique(tid):
                    carried.add(tid)
    return carried


# How many checked techniques one question asks. The question already sizes
# what it shows to the judge's window (``JudgeAgent._question_room``), and the
# checked ones go in only where that window has room left
# (``JudgeAgent.decide_techniques``); a window it cannot learn measures
# nothing, so the count is bounded here too. Twice the most any of the six
# stored benchmark runs listed (16), so no measured run is cut, while a tool
# answer that names hundreds of ids cannot turn the one question into hundreds
# of answers to write. Which ids are kept is decided by the question's order:
# an id a call gave as a whole argument value first, so hundreds of id-shaped
# tokens inside one argument string or one answer cannot push out an id an
# agent looked up on its own.
MAX_CHECKED_QUESTIONS = 32
CHECKED_CAP_REASON = (
    f"not asked: the question asks at most {MAX_CHECKED_QUESTIONS} techniques an agent "
    "checked: ids a call gave as a whole argument first, then ids inside a longer "
    "argument, then ids only a tool's answer named, each first seen first"
)
CHECKED_WINDOW_REASON = (
    "not asked: the judge's window had no room left for it after the other techniques, "
    "the reports and the evidence"
)


def _checked_rank(mentions: Sequence[Any]) -> int:
    """Where a checked id stands in the question's order: 0, 1 or 2 (see the caller)."""
    from malspark.analysis.checked_techniques import IN_ARGUMENTS

    if any(m.whole for m in mentions):
        return 0
    return 1 if any(m.place == IN_ARGUMENTS for m in mentions) else 2


def checked_technique_questions(
    stix_output: dict[str, Any] | None,
    isr_reports: dict[str, Any] | None,
    ledger: Sequence[Any] | None,
) -> list[TechniqueQuestion]:
    """(d) Each technique an agent checked or a tool named that nothing carries, as a question.

    The ids any entry's call arguments write and any answer's declared
    technique field names (``analysis.checked_techniques``) that no final
    claim, finding or bundle object carries (:func:`carried_technique_ids`),
    in the order first seen. Each states where it was seen and the entries
    the final claims of each agent that passed it cite. Without a ledger,
    none. Linear in the ledger and the claims.
    """
    if not ledger:
        return []
    from malspark.analysis.checked_techniques import checked_techniques, claim_entries

    found = checked_techniques(ledger, carried_technique_ids(stix_output, isr_reports))
    if not found:
        return []
    cited = claim_entries(isr_reports)
    questions: list[TechniqueQuestion] = []
    # First an id some call gave as a whole argument value (an agent checking
    # it), then one found inside a longer argument string, then one only a
    # tool's answer named; each group in the order first seen. Stable, so the
    # order within a group is the ledger's.
    ordered = sorted(found.items(), key=lambda item: _checked_rank(item[1]))
    for tid, mentions in ordered:
        agents = list(dict.fromkeys(m.agent for m in mentions))
        questions.append(
            TechniqueQuestion(
                tid,
                "checked",
                checked=[(m.agent, m.entry_id, m.place) for m in mentions],
                claim_entries={agent: list(cited.get(agent) or []) for agent in agents},
            )
        )
    return questions


# Why a technique the judge's question would name is left out of it: the
# report does not publish it whatever the judge says.
NOT_ASKED_UNKNOWN_ID = "not asked: the ATT&CK catalogue has no entry for this id in any domain"

# Why an id the catalogue rejects is not published, when no retired row says more.
NO_ENTRY_IN_ANY_DOMAIN = "the ATT&CK catalogue has no entry for this id in any domain"


def unknown_id_reason(technique_id: str) -> str:
    """Why an id the catalogue rejects is not published, retired or never catalogued.

    A retired id says what happened to it (``attck_loader.retired_reason``):
    the release that retired it, or the bundle's own revoked or deprecated
    mark, and the id that revoked it. Only an id the vendored retired set does
    not carry has "no entry in any domain".
    """
    try:
        from malspark.memory.attck_loader import retired_reason

        retired = retired_reason(technique_id)
    except Exception:  # noqa: BLE001 — a reason unread is the plain one
        retired = None
    if retired:
        return f"the ATT&CK catalogue has no current entry for this id: it was {retired}"
    return NO_ENTRY_IN_ANY_DOMAIN


def not_asked_unknown_id(technique_id: str) -> str:
    """The not-asked note for an id the catalogue rejects (:func:`unknown_id_reason`)."""
    return f"not asked: {unknown_id_reason(technique_id)}"


def judge_questions(
    stix_output: dict[str, Any] | None,
    isr_reports: dict[str, Any] | None,
    sample: dict[str, Any] | None = None,
    *,
    attck: Any = None,
    ledger: Sequence[Any] | None = None,
    ask_undescribed: bool = True,
    submitted: Mapping[str, str] | None = None,
) -> tuple[list[TechniqueQuestion], dict[str, str]]:
    """The techniques to put to the judge after its verdict, and the ones left out, with why.

    With ``attck``, the catalogue the analysts' check reads, (c) each
    technique every claim naming which the check says does not describe it
    (``validation.claim_does_not_describe_violation``) is asked about too,
    once, with the check's finding: as ``undescribed`` when the bundle carries
    it, and on its ``claimed`` question when it does not.

    (a) Each technique an analyst claimed that the judge's bundle carries
    neither as an attack-pattern nor on an edge, and (b) each technique named
    only on a finding — on no claim and not in the bundle; in the order they
    were named. An id the catalogue rejects — on the claim's own flag or asked
    here, as the matrix asks it — or one the routed sample cannot host is not
    asked: the matrix keeps it out of the published list before any answer is
    read. Those come back as ``{id: "not asked: <reason>"}``.

    With ``ledger``, each question states its layers beside the distinct
    evidence roots its mentions cite, where the mentions are listed, and (d)
    each id an agent's call arguments or a tool answer's declared technique
    field named that no final claim, finding or bundle object carries is asked
    about as ``checked`` (:func:`checked_technique_questions`), to map to
    ledger entries or decline; the catalogue and the sample's scope leave one
    out as they leave out any other.

    ``ask_undescribed=False`` is ``validation.feedback`` set to
    ``record_only``: the check's finding asks nothing. A technique (c) would
    ask about as ``undescribed`` is left out with that reason
    (``feedback_mode.NOT_ASKED_IN_RECORD_ONLY``), and a ``claimed`` question
    carries no finding.

    With ``ledger`` and ``submitted``, the ``file_name`` and ``sha256`` the
    sample's process tree is found by, (e) each technique only processes
    outside that tree stand behind (``foreign_techniques``) is asked about
    with that fact, once: on the question it already has, and as ``foreign``
    when the bundle carries it and nothing else asks. ``record_only`` puts
    this fact to the judge no more than the check's. The roots line then names
    each sandbox process by its image and its side of the tree.
    """
    in_bundle = bundle_technique_ids(stix_output)
    # The techniques (c) asks about only for the check's finding, not asked.
    unasked_checks: list[str] = []
    questions: dict[str, TechniqueQuestion] = {}
    claimed: set[str] = set()
    flagged: set[str] = set()
    # Every claim naming each technique, in the order named, for the check below.
    by_technique: dict[str, list[tuple[str, Any, tuple[str, str, list[str]]]]] = {}
    # The findings naming a technique the bundle carries and no claim names.
    on_findings: dict[str, list[tuple[str, str, list[str]]]] = {}
    for agent_name, isr in (isr_reports or {}).items():
        agent = str(getattr(isr, "agent_id", "") or agent_name)
        for claim in getattr(isr, "claims", None) or []:
            tid = str(getattr(claim, "technique_id", "") or "").strip().upper()
            if not tid or says_no_technique(tid):
                continue
            claimed.add(tid)
            if not getattr(claim, "technique_id_valid", True):
                flagged.add(tid)
            evidence = str(getattr(claim, "evidence_ref", "") or "")
            mention = (
                agent,
                with_beside_note(str(getattr(claim, "claim", "") or ""), claim),
                list(dict.fromkeys(found.lower() for found in ENTRY_ID_RE.findall(evidence))),
            )
            by_technique.setdefault(tid, []).append((agent, claim, mention))
            if tid in in_bundle:
                continue
            questions.setdefault(tid, TechniqueQuestion(tid, "claimed")).mentions.append(mention)
    if attck is not None:
        technique_rows = TechniqueRows(ledger or ())
        for tid, rows in by_technique.items():
            claims = [claim for _agent, claim, _mention in rows]
            check = _undescribed(tid, claims, attck, sample, technique_rows)
            if not check:
                continue
            if not ask_undescribed:
                if tid not in questions:
                    unasked_checks.append(tid)
                continue
            question = questions.get(tid)
            if question is None:
                question = TechniqueQuestion(
                    tid, "undescribed", [mention for _agent, _claim, mention in rows]
                )
                questions[tid] = question
            question.check = check
    for agent_name, isr in (isr_reports or {}).items():
        agent = str(getattr(isr, "agent_id", "") or agent_name)
        for finding in getattr(isr, "findings", None) or []:
            title = str(getattr(finding, "title", "") or "")
            detail = str(getattr(finding, "detail", "") or "")
            text = f"{title} — {detail}" if title and detail else title or detail
            ids = [str(i) for i in (getattr(finding, "evidence_ids", None) or []) if str(i)]
            for raw in getattr(finding, "technique_ids", None) or []:
                tid = str(raw or "").strip().upper()
                if not tid or says_no_technique(tid) or tid in claimed:
                    continue
                if tid in in_bundle:
                    on_findings.setdefault(tid, []).append((agent, text, ids))
                    continue
                questions.setdefault(tid, TechniqueQuestion(tid, "finding")).mentions.append(
                    (agent, text, ids)
                )
    # (d) Each id an agent checked or a tool's answer named that nothing carries.
    for question in checked_technique_questions(stix_output, isr_reports, ledger):
        questions.setdefault(question.technique_id, question)
    processes, roots_of = _sample_processes(ledger, submitted)
    if processes is not None:
        mentions = {
            **on_findings,
            **{tid: [mention for *_, mention in rows] for tid, rows in by_technique.items()},
        }
        candidates = [*questions, *sorted(in_bundle - set(questions))]
        for tid, fact in _foreign(candidates, isr_reports, ledger, processes, roots_of).items():
            if not ask_undescribed:
                if tid not in questions:
                    unasked_checks.append(tid)
                continue
            question = questions.setdefault(
                tid, TechniqueQuestion(tid, "foreign", list(mentions.get(tid) or []))
            )
            question.foreign = fact
    ids = list(questions)
    unknown = flagged | _unknown_to_the_catalogue(ids)
    out_of_scope = _out_of_scope(ids, sample)
    not_asked: dict[str, str] = {}
    for tid in ids:
        if tid in unknown:
            not_asked[tid] = not_asked_unknown_id(tid)
        elif out_of_scope.get(tid):
            not_asked[tid] = f"not asked: {out_of_scope[tid]}"
    if unasked_checks:
        from malspark.pipeline.feedback_mode import NOT_ASKED_IN_RECORD_ONLY

        for tid in unasked_checks:
            not_asked.setdefault(tid, NOT_ASKED_IN_RECORD_ONLY)
    # The checked questions past the cap, in their order (agents' calls before
    # answers, each first seen first), are left out and recorded so.
    checked_ids = [
        tid for tid, q in questions.items() if q.kind == "checked" and tid not in not_asked
    ]
    for tid in checked_ids[MAX_CHECKED_QUESTIONS:]:
        not_asked[tid] = CHECKED_CAP_REASON
    asked = [q for tid, q in questions.items() if tid not in not_asked]
    if ledger and asked:
        # The report row's own fact: the layers ``independent_statements``
        # credits and the roots of every statement naming the id, each read
        # from its text and its evidence line, as the matrix reads them.
        roots_of = roots_of if roots_of is not None else run_roots(ledger)
        asserting = asserting_entries(ledger)
        statements = technique_statements(isr_reports)
        by_id: dict[str, str] = {}
        for raw in statements:
            by_id.setdefault(raw.strip().upper(), raw)
        for question in asked:
            key = question.technique_id
            said, cited = statements.get(key) or statements.get(by_id.get(key, ""), ([], []))
            counted = RootCount()
            counted.read(roots_of, cited, asserting.get(key.upper(), ()))
            layers = len(independent_statements(said)[0])
            question.roots = layers_and_roots(layers, counted.roots, counted.not_read)
            if processes is not None:
                question.roots = processes.roots_said(question.roots, counted.roots)
        _offer_read_code(asked, isr_reports, ledger, statements, by_id)
    return asked, not_asked


def _offer_read_code(
    questions: Sequence[TechniqueQuestion],
    isr_reports: dict[str, Any] | None,
    ledger: Sequence[Any],
    statements: Mapping[str, tuple[Any, list[Cited]]],
    by_id: Mapping[str, str],
) -> None:
    """Give each question the code read on its routines that nothing cites for it.

    A technique an analyst claims is offered that analyst's own reads; one only
    a finding or a tool names is offered any analyst's. Never raises: an offer
    not read is none.
    """
    try:
        read = ReadCode(ledger)
        claiming: dict[str, set[str]] = {}
        for agent_name, isr in (isr_reports or {}).items():
            agent = str(getattr(isr, "agent_id", "") or agent_name)
            for claim in getattr(isr, "claims", None) or []:
                tid = str(getattr(claim, "technique_id", "") or "").strip().upper()
                claiming.setdefault(tid, set()).add(agent)
        for question in questions:
            tid = question.technique_id
            _said, cited = statements.get(tid) or statements.get(by_id.get(tid, ""), ([], []))
            ids = [i for _text, held, _absent in cited for i in held]
            ids += [i for _agent, _text, held in question.mentions for i in held]
            if question.kind == "checked":
                ids += [entry_id for _agent, entry_id, _place in question.checked]
            question.offered = read.offered(
                [text for text, *_ in cited],
                ids,
                agents=claiming.get(tid),
                rules_naming=tid,
            )
    except Exception as exc:  # noqa: BLE001 — the question is asked without them
        logger.warning("capability_matrix: the read code was not offered (%s)", exc)


def _sample_processes(
    ledger: Sequence[Any] | None, submitted: Mapping[str, str] | None
) -> tuple[Any, Any]:
    """The run's listed processes against the sample's tree, and its roots; ``None`` for neither.

    Never raises: a listing that cannot be read places no process.
    """
    if not ledger or submitted is None:
        return None, None
    try:
        from malspark.extractors.foreign_techniques import SampleProcesses

        processes = SampleProcesses(
            ledger, str(submitted.get("file_name") or ""), str(submitted.get("sha256") or "")
        )
        return processes, run_roots(ledger)
    except Exception as exc:  # noqa: BLE001 — a fact not read asks nothing
        logger.warning("capability_matrix: the process listing was not read (%s)", exc)
        return None, None


def _foreign(
    ids: Sequence[str],
    isr_reports: dict[str, Any] | None,
    ledger: Sequence[Any] | None,
    processes: Any,
    roots_of: Any,
) -> dict[str, str]:
    """The fact of each technique of ``ids`` only processes outside the tree did. Never raises."""
    try:
        from malspark.extractors.foreign_techniques import foreign_techniques

        return foreign_techniques(ids, isr_reports, ledger, processes, roots_of)
    except Exception as exc:  # noqa: BLE001 — a fact not read asks nothing
        logger.warning("capability_matrix: whose acts the techniques are was not read (%s)", exc)
        return {}


def _undescribed(
    technique_id: str,
    claims: list[Any],
    attck: Any,
    sample: dict[str, Any] | None = None,
    technique_rows: TechniqueRows | None = None,
) -> str:
    """The check's finding when every claim in ``claims`` is asked the does-not-describe question.

    Asked as the analysts' check asks it (``claim_asked_whether_it_describes``):
    a claim that reads as absence, or whose id the catalogue does not know or
    the sample cannot host, is asked its own question instead, and a
    technique with such a claim carries no finding. ``technique_rows`` reads the
    entries the claims cite, as that check reads them. ``""`` otherwise.
    """
    try:
        from malspark.pipeline.validation import (
            claim_asked_whether_it_describes,
            undescribed_technique_finding,
        )

        if not claims or not all(
            claim_asked_whether_it_describes(claim, technique_id, attck, sample, technique_rows)
            for claim in claims
        ):
            return ""
        return undescribed_technique_finding(technique_id, attck, len(claims))
    except Exception as exc:  # noqa: BLE001 — a check that cannot run asks nothing
        logger.debug(
            "capability_matrix: the describe check for %s did not run (%s)", technique_id, exc
        )
        return ""


def techniques_for_the_judge(
    stix_output: dict[str, Any] | None,
    isr_reports: dict[str, Any] | None,
    sample: dict[str, Any] | None = None,
    *,
    attck: Any = None,
) -> list[TechniqueQuestion]:
    """The techniques :func:`judge_questions` puts to the judge, given the same catalogue.

    ``JudgeAgent.decide_techniques`` passes the vendored catalogue, which adds
    the techniques no claim naming which uses its terms; without it those are
    not listed.
    """
    return judge_questions(stix_output, isr_reports, sample, attck=attck)[0]


# How many entries a checked question names per agent and place before it
# says how many more there are. The entries name where the id was seen, and
# a few of them say that; the review keeps every one (``TechniqueQuestion.
# checked``), and a ledger that passed one id fifty thousand times does not
# make a line of fifty thousand ids.
CHECKED_ENTRIES_SHOWN = 3


def checked_question_line(question: TechniqueQuestion) -> str:
    """Where a ``checked`` question says its id was seen: each agent with its entries, by place.

    At most :data:`CHECKED_ENTRIES_SHOWN` entries per agent and place, then
    how many more. Linear in the places listed.
    """
    from malspark.analysis.checked_techniques import IN_ARGUMENTS

    # Insertion-ordered dicts as ordered sets: each entry once, in the order seen.
    by_agent: dict[str, dict[str, dict[str, None]]] = {}
    for agent, entry_id, place in question.checked:
        by_agent.setdefault(agent, {}).setdefault(place, {})[entry_id] = None
    parts = []
    for agent, places in by_agent.items():
        said = []
        for place, held in places.items():
            ids = list(held)
            shown = ", ".join(ids[:CHECKED_ENTRIES_SHOWN])
            more = len(ids) - CHECKED_ENTRIES_SHOWN
            if more > 0:
                shown += f" and {more} more"
            said.append(f"in the {'arguments' if place == IN_ARGUMENTS else 'answer'} of {shown}")
        parts.append(f"{agent or 'an unnamed agent'} {' and '.join(said)}")
    return "; ".join(parts)


def mapped_decisions(review: TechniqueReview | None) -> list[Any]:
    """The judge's maps that stand: ``map`` decisions no check declined, each with its entries."""
    if review is None:
        return []
    return [
        d
        for d in review.checked_decisions
        if d.decision == "map" and d.evidence_ids and not d.declined_by_check
    ]


def _map_refusal(decision: Any, sample: dict[str, Any] | None) -> str:
    """Why a check refused the judge's map, as a reader of the matrix is told it.

    The absence and the describe check write their finding as a question to the
    analyst who made the claim; here it is said of the judge's reason. The platform
    check's own is stated by :func:`_out_of_scope`. Any other finding is a statement
    already.
    """
    from malspark.pipeline.validation import (
        ABSENCE_CLAIM_CODE,
        CLAIM_DOES_NOT_DESCRIBE_CODE,
        PLATFORM_MISMATCH_CODE,
    )

    if decision.declined_by_check == PLATFORM_MISMATCH_CODE:
        tid = decision.technique_id
        if stated := _out_of_scope([tid], sample, stated=True).get(tid):
            return stated
    said = {
        ABSENCE_CLAIM_CODE: "the reason it gave reads as saying the behaviour is absent",
        CLAIM_DOES_NOT_DESCRIBE_CODE: (
            "the reason it gave shares no term with the technique: not its name, its tactic or "
            "the words that describe it"
        ),
    }
    return said.get(decision.declined_by_check, str(decision.check_finding or ""))


def _catalogue_lookups(ledger: Sequence[Any] | None) -> set[str]:
    """The entries that only looked the catalogue up, for any technique.

    An entry whose call's arguments name a technique id its answer's declared
    technique field does not (:func:`_lookups`, for every id): its answer
    describes the technique asked about and says nothing of the sample.
    Linear in the ledger.
    """
    from malspark.analysis.checked_techniques import answer_technique_ids, argument_technique_ids

    found: set[str] = set()
    for entry in ledger or ():
        named = set(argument_technique_ids(entry))
        if named and named - set(answer_technique_ids(entry)):
            found.add(str(getattr(entry, "id", "") or "").strip().lower())
    return found


def _lookups(ledger: Sequence[Any] | None, ids: Collection[str]) -> dict[str, set[str]]:
    """Per technique id of ``ids``, the entries that named it in their call's arguments only.

    An entry whose answer's declared technique field names the id too is not
    one: its answer states it. Linear in the ledger.
    """
    from malspark.analysis.checked_techniques import answer_technique_ids, argument_technique_ids

    wanted = {str(t).upper() for t in ids}
    out: dict[str, set[str]] = {tid: set() for tid in wanted}
    for entry in ledger or ():
        named = wanted.intersection(argument_technique_ids(entry))
        if not named:
            continue
        named -= set(answer_technique_ids(entry))
        entry_id = str(getattr(entry, "id", "") or "").strip().lower()
        for tid in named:
            out[tid].add(entry_id)
    return out


class _NamedRows:
    """The row check of one review: the run's rows, and what each question showed the judge."""

    def __init__(
        self,
        ledger: Sequence[Any] | None,
        texts: Mapping[str, str] | None,
        questions: Sequence[TechniqueQuestion],
    ):
        self._rows = ActRows(ledger, texts)
        self._read = ReadCode(ledger)
        self._shown: dict[str, list[str]] = {
            q.technique_id.upper(): [
                *(i for _agent, _text, ids in q.mentions for i in ids),
                *(offered.entry_id for offered in q.offered),
                *(i for ids in q.claim_entries.values() for i in ids),
            ]
            for q in questions
        }

    def settled(self, decision: Any) -> dict[str, Any]:
        """What the check adds to one keep or map: nothing, a finding, another entry, or a refusal.

        A row not found in the entry named is looked for in the others the judge was shown for
        the technique, and the one it stands in is cited in that entry's place. Found nowhere,
        a keep stands with the remark, for an analyst claimed it with entries of its own; a map
        on a row of code or beside signatures is refused, since no claim stands behind it. It
        stands with the remark where the entry holds its lines and none of them says which one
        is meant, and beside any other record of the run, since a record told in words may be
        there.
        """
        given = decision.evidence_id.strip().lower()
        checked = self._rows.check(given, decision.row)
        if not checked.found and self._rows.can_show(given) and decision.row.strip():
            others = [
                *getattr(decision, "evidence_ids", ()),
                *self._shown.get(decision.technique_id.upper(), ()),
            ]
            if other := self._rows.elsewhere(given, decision.row, others, self._read):
                moved: dict[str, Any] = {
                    "evidence_id": other,
                    "check_finding": f"{ROW_GIVEN_AS}{given}",
                }
                if decision.decision == "map":
                    cited = [
                        other if str(i).strip().lower() == given else i
                        for i in decision.evidence_ids
                    ]
                    moved["evidence_ids"] = list(dict.fromkeys([*cited, other]))
                return moved
        missing = (
            checked.note == ROW_NOT_FOUND
            and self._rows.is_code(given)
            and not self._rows.holds_every_line(given, decision.row)
        )
        falls = not checked.refused and (missing or self._rows.refuses_a_map(given, checked))
        if decision.decision == "map" and falls:
            checked = RowCheck(row_not_found(given), False)
        if checked.refused:
            found = refusal_finding(checked)
            return {"declined_by_check": found.code, "check_finding": found.message}
        return {"check_finding": checked.note} if checked.note else {}


def settle_kept_techniques(
    review: TechniqueReview,
    ledger: Sequence[Any] | None,
    texts: Mapping[str, str] | None = None,
    questions: Sequence[TechniqueQuestion] = (),
) -> TechniqueReview:
    """``review`` with each keep whose row does not stand marked by the check (``act_rows``).

    The judge's decision, row and reason stay as written, and its entry too unless the row
    stands in another one of its ``questions``. Only for a question that asked for the row
    (``TechniqueReview.rows_asked``).
    """
    if not review.rows_asked:
        return review
    rows = _NamedRows(ledger, texts, questions)
    return review.model_copy(
        update={
            "decisions": [
                d.model_copy(update=rows.settled(d)) if d.decision == "keep" else d
                for d in review.decisions
            ]
        }
    )


def questions_without_a_row(
    questions: Sequence[TechniqueQuestion],
    stix_output: dict[str, Any] | None,
    ledger: Sequence[Any] | None,
    texts: Mapping[str, str] | None = None,
) -> list[str]:
    """The claimed techniques of ``questions`` no cited entry of which can show an act.

    Read for a question that had no answer, or none that could be read for all
    of them: what the bundle carries stands on the verdict, and is not listed.
    """
    rows = ActRows(ledger, texts)
    carried = bundle_technique_ids(stix_output)
    return [
        q.technique_id
        for q in questions
        if q.kind == "claimed"
        and q.technique_id not in carried
        and not any(rows.can_show(i) for _agent, _text, ids in q.mentions for i in ids)
    ]


def settle_mapped_techniques(
    review: TechniqueReview,
    stix_output: dict[str, Any] | None,
    isr_reports: dict[str, Any] | None,
    sample: dict[str, Any] | None = None,
    *,
    ledger: Sequence[Any] | None = None,
    attck: Any = None,
    texts: Mapping[str, str] | None = None,
    questions: Sequence[TechniqueQuestion] = (),
) -> TechniqueReview:
    """``review`` with each ``map`` that fails a check recorded as declined by that check.

    A map is asked what an analyst's claim of the technique is asked
    (``validation.mapped_technique_violations``: entries this run's ledger
    holds, at least one, not all of them entries that only looked the id up;
    the catalogue, the absence reading, the sample's scope and the describe
    check). Where the question asked for the row that shows the technique
    (``TechniqueReview.rows_asked``), the row the map names is checked too
    (``extractors.act_rows``; ``texts`` are the answers as the judge was shown
    them), and a line of code, or a row beside signatures, found in no entry of its
    ``questions`` declines the map.
    Then, by the family rule, a mapped parent technique one of whose
    sub-techniques the report publishes is declined
    (``validation.parent_beside_sub_technique_violation``): the published set
    is the matrix's own, built from the bundle with the review so far. The
    first finding names the decline; the judge's entries and reason are kept.
    Never raises: a check that cannot run declines the map, since a map is
    published only on the checks' word, and with no catalogue (``attck``
    ``None``) the catalogue's checks cannot run.
    """
    from malspark.pipeline.validation import (
        mapped_technique_violations,
        parent_beside_sub_technique_violation,
    )

    decisions = list(review.checked_decisions)
    if not any(d.decision == "map" for d in decisions):
        return review

    def _declined(index: int, code: str, finding: str) -> None:
        decisions[index] = decisions[index].model_copy(
            update={"decision": "decline", "declined_by_check": code, "check_finding": finding}
        )

    def _settled() -> TechniqueReview:
        return review.model_copy(update={"checked_decisions": decisions})

    if attck is None:
        for index, decision in enumerate(decisions):
            if decision.decision == "map":
                _declined(index, CHECK_NOT_RUN, NO_CATALOGUE_FINDING)
        return _settled()
    rows: _NamedRows | None = None
    ledger_ids = [str(getattr(e, "id", "") or "") for e in ledger or ()]
    lookups = _lookups(ledger, [d.technique_id for d in decisions if d.decision == "map"])
    technique_rows = TechniqueRows(ledger or ())
    for index, decision in enumerate(decisions):
        if decision.decision != "map":
            continue
        try:
            found = mapped_technique_violations(
                decision.technique_id,
                decision.reason,
                decision.evidence_ids,
                ledger_ids,
                attck=attck,
                sample=sample,
                lookups=lookups.get(decision.technique_id.upper(), set()),
                rows=technique_rows,
            )
        except Exception as exc:  # noqa: BLE001 — unchecked is not published
            logger.warning(
                "capability_matrix: the checks of the map of %s did not run (%s)",
                decision.technique_id,
                exc,
            )
            _declined(index, CHECK_NOT_RUN, f"the checks did not run ({type(exc).__name__})")
            continue
        if found:
            _declined(index, found[0].code, found[0].message)
            continue
        if not review.rows_asked:
            continue
        rows = rows or _NamedRows(ledger, texts, questions)
        checked = rows.settled(decision)
        if checked.get("declined_by_check"):
            _declined(index, checked["declined_by_check"], checked["check_finding"])
        elif checked:
            decisions[index] = decision.model_copy(update=checked)
    if not mapped_decisions(_settled()):
        return _settled()
    try:
        bundle = {**(stix_output or {}), TECHNIQUE_REVIEW_PROPERTY: _settled().model_dump()}
        published = {
            m.technique_id.upper()
            for m in build_capability_matrix(
                stix_output=bundle, isr_reports=isr_reports, sample=sample
            )[1]
        }
    except Exception as exc:  # noqa: BLE001 — unchecked is not published
        logger.warning("capability_matrix: the published list was not read (%s)", exc)
        for index, decision in enumerate(decisions):
            if decision.decision == "map":
                _declined(index, CHECK_NOT_RUN, f"the checks did not run ({type(exc).__name__})")
        return _settled()
    for index, decision in enumerate(decisions):
        if decision.decision != "map":
            continue
        parent = parent_beside_sub_technique_violation(decision.technique_id, published)
        if parent is not None:
            _declined(index, parent.code, parent.message)
    return _settled()


# The finding on a map settled with no ATT&CK catalogue to ask.
NO_CATALOGUE_FINDING = "the ATT&CK catalogue could not be read, so the map's checks did not run"
# What a map's record says when its checks could not run: it is not published.
CHECK_NOT_RUN = "not checked"
