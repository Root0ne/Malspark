"""What each technique id was claimed by, put in front of the judge.

Deliberately no arithmetic. Hand a judge one weighted number per technique and
it treats that number as the answer and its own reading of the evidence as
commentary — and nobody can say where the number came from, because it comes
from a table of constants rather than from the sample.

So the block carries the same information without the summing: the technique
id, every source that named it, and what each source said its own confidence
was. Two analysts and a capa rule agreeing is three lines; what that is worth
is the judge's decision, which is the judge's job.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from malspark.analysis.launch_ordered import launch_ordered
from malspark.analysis.technique_ids import (
    TECHNIQUE_ID_EXACT_RE,
    api_capability_hits,
    asserts_of_the_sample,
    ids_in_field,
    rows_of_the_sample,
    sigma_technique_ids,
    technique_ids_in,
)
from malspark.core.declared_reading import bare_name, facts_of, kind_of, read_by_name, reads_as
from malspark.core.tool_declarations import select
from malspark.memory.attck_loader import technique_label
from malspark.schemas.isr_models import carried_beside_number

# Every technique and every source is named. The judge's prompt this block
# goes into is sized from the judge's own window, and it is shortened there,
# with a notice, only when the window cannot hold it.

# The tools whose technique id is a statement about this sample are the ones
# that declare ``asserts_techniques`` (a rule that matched it, a table matching
# one of its command lines, a sandbox signature raised while it ran, which says
# whose act it is only where it names a process), each
# under the name its declaration gives a corroboration row (``source``; the
# tool's own name when it gives none). Nothing else asserts: a reference
# lookup answers what an id is, not what the sample does, and the catalogue's
# association is read apart by ``catalogue_associations``. An entry written
# before facts were stored is read by the facts the platform ships for its
# name (``core.declared_reading``).


# Added to the line of a technique a sandbox signature names and is no source of.
OTHERS_NOT_COUNTED = (
    " [a sandbox signature raised only by processes outside the sample's process tree is not "
    "counted]"
)


# Added to the line of a technique every tagging sandbox signature of which names
# no process: it stays a source, and is not said to be the sample's own act.
WHOSE_ACT_NOT_SAID = (
    " [the sandbox signature that names it names no process: whose act it describes is not stated]"
)


def asserting_source(entry: Any) -> str | None:
    """The name a corroboration row gives ``entry``'s tool, or ``None`` when it asserts nothing."""
    facts = facts_of(entry)
    if facts is None or not facts.asserts_techniques:
        return None
    return facts.source or bare_name(getattr(entry, "tool", ""))


def asserting_labels(ledger: Sequence[Any] | None) -> dict[str, str]:
    """``{tool name: corroboration name}`` for the asserting tools of ``ledger``.

    :func:`collect` names an asserting tool by its own name; a corroboration
    row names it by this (``sigma`` for both Sigma tools).
    """
    labels: dict[str, str] = {}
    for entry in ledger or []:
        source = asserting_source(entry)
        if source is not None:
            labels.setdefault(bare_name(getattr(entry, "tool", "")), source)
    return labels


def asserted_techniques(
    entry: Any, ordered: Mapping[str, Collection[str]] | None = None
) -> set[str]:
    """Every technique id an asserting entry's answer names, where its tool declares them.

    An entry with no stored facts is read in the shapes the platform's own
    tools emit (:func:`_technique_ids`), as it always was. A row that states
    only processes outside the sample's tree raised it asserts none
    (``technique_ids.asserts_of_the_sample``), nor does a signature the launch
    text of its detonation asked for (``ordered``: ``launch_ordered`` of the ledger).
    """
    asked = (ordered or {}).get(str(getattr(entry, "id", "") or "").strip().lower(), ())
    return _named_in(entry, rows_of_the_sample(getattr(entry, "structured", None), asked))


def asserting_entries(ledger: Sequence[Any] | None) -> dict[str, list[str]]:
    """``{technique id: [entry id]}``: the asserting entries whose own rows name each technique.

    In ledger order, each id as the entry writes it. An entry that repeats an earlier
    one and an id the catalogue does not hold (:func:`invalid_technique_ids`) are left out.
    """
    entries = list(ledger or ())
    invalid = invalid_technique_ids(entries)
    ordered = launch_ordered(entries)
    found: dict[str, list[str]] = {}
    for entry in entries:
        if asserting_source(entry) is None or getattr(entry, "repeated_of", None):
            continue
        for tid in asserted_techniques(entry, ordered):
            if tid not in invalid:
                found.setdefault(tid, []).append(str(getattr(entry, "id", "") or ""))
    return found


def _named_in(entry: Any, structured: Any) -> set[str]:
    """The technique ids ``structured``, an answer of ``entry``'s tool, names as it declares."""
    if read_by_name(entry):
        return _technique_ids(structured)
    facts = facts_of(entry)
    found: set[str] = set()
    for held in facts.techniques if facts is not None else ():
        for value in select(structured, held.path):
            found.update(ids_in_field(value, held.format))
    return found


def _left_to_others(ledger: Sequence[Any] | None) -> dict[str, set[str]]:
    """``{technique id: {tool}}`` for the techniques only a sandbox signature left out names.

    One left out because only processes outside the sample's tree raised it
    (``technique_ids.asserts_of_the_sample``). Linear in the ledger.
    """
    found: dict[str, set[str]] = {}
    for entry in ledger or ():
        if kind_of(entry) != "sandbox_signatures" or asserting_source(entry) is None:
            continue
        answer = getattr(entry, "structured", None)
        kept = rows_of_the_sample(answer)
        if kept is answer:
            continue
        for tid in _named_in(entry, answer) - _named_in(entry, kept):
            found.setdefault(tid, set()).add(bare_name(getattr(entry, "tool", "")))
    return found


def _whose_act_unstated(
    ledger: Sequence[Any] | None, ordered: Mapping[str, Collection[str]]
) -> set[str]:
    """The techniques sandbox signatures assert whose every tagging row names no process.

    Such a row says so itself (``sandbox_report.WHOSE_ACT_KEY``); an answer
    recorded before rows did says nothing. Linear in the ledger.
    """
    from malspark.schemas.sandbox_report import WHOSE_ACT_KEY, WHOSE_ACT_NOT_STATED

    unstated: set[str] = set()
    placed: set[str] = set()
    for entry in ledger or ():
        if kind_of(entry) != "sandbox_signatures" or asserting_source(entry) is None:
            continue
        asked = ordered.get(str(getattr(entry, "id", "") or "").strip().lower(), ())
        answer = rows_of_the_sample(getattr(entry, "structured", None), asked)
        rows = answer.get("signatures") if isinstance(answer, Mapping) else None
        for row in rows if isinstance(rows, list) else ():
            if isinstance(row, Mapping):
                into = unstated if row.get(WHOSE_ACT_KEY) == WHOSE_ACT_NOT_STATED else placed
                into.update(technique_ids_in(row.get("technique_ids")))
    return unstated - placed


@dataclass(frozen=True)
class Held:
    """What one agent's answer in force says of one technique: its own numbers for it.

    ``claims`` is the number of each claim in force that names it, ``findings``
    that of each finding naming it whose number no such claim gives: a finding
    that restates a claim is no second statement. ``earlier`` marks a technique
    only an earlier wording of a claim claims, where the later wording that
    stands beside it does not (``ClaimEvidence.carried_beside``); the later
    one's text may still name it, to deny it for one.
    """

    claims: tuple[float | None, ...] = ()
    findings: tuple[float | None, ...] = ()
    earlier: bool = False

    @property
    def confidence(self) -> float | None:
        """The highest number given, or ``None`` when none was."""
        return max((n for n in (*self.claims, *self.findings) if n is not None), default=None)

    def words(self) -> str:
        """The numbers as the judge reads them, or ``""`` when the agent gave none.

        ``0.95``; ``0.95; 2 claims, 0.55 to 0.95`` where separate statements
        give different numbers.
        """
        given = [n for n in (*self.claims, *self.findings) if n is not None]
        if not given:
            return ""
        low, high = f"{min(given):.2f}", f"{max(given):.2f}"
        if self.earlier:
            return f"{high} in an earlier wording of a claim; its later wording does not claim it"
        if low == high:
            return high
        counted = " and ".join(
            f"{n} {what}{'' if n == 1 else 's'}"
            for held, what in ((self.claims, "claim"), (self.findings, "finding"))
            if (n := sum(1 for number in held if number is not None))
        )
        return f"{high}; {counted}, {low} to {high}"


def _held_claims(isr: Any) -> dict[str, tuple[list[float | None], bool]]:
    """``{technique id: (the number of each claim that claims it now, earlier wording only)}``.

    The answer in force is what the merge of the revisions left
    (``pipeline.revision_merge``): a claim written again or withdrawn is not in
    it. A claim it carried beside a later wording of the same claim is an
    earlier version of that one, so where the later wording claims the technique
    too, only its number counts. Where it does not, the earlier one was not
    withdrawn and still claims it: it counts, marked, when no other claim does.
    """
    from malspark.pipeline.validation import claim_block_indexes

    claims = list(getattr(isr, "claims", None) or [])
    named: list[tuple[str, Any]] = []
    by_number: dict[int, set[str]] = {}
    for block, claim in zip(claim_block_indexes(claims), claims, strict=True):
        tid = str(getattr(claim, "technique_id", "") or "").strip().upper()
        if tid and getattr(claim, "technique_id_valid", True):
            named.append((tid, claim))
            by_number.setdefault(block + 1, set()).add(tid)
    # Per technique: the numbers of the claims in force, of the earlier wordings
    # whose later one does not claim it, and of those whose later one does.
    held: dict[str, tuple[list[float | None], list[float | None], list[float | None]]] = {}
    for tid, claim in named:
        now, unnamed, replaced = held.setdefault(tid, ([], [], []))
        later = carried_beside_number(getattr(claim, "carried_beside", ""))
        number = _as_confidence(getattr(claim, "confidence", None))
        if later is None:
            now.append(number)
        else:
            (replaced if tid in by_number.get(later, ()) else unnamed).append(number)
    return {
        tid: (now or unnamed or replaced, not now and bool(unnamed))
        for tid, (now, unnamed, replaced) in held.items()
    }


def _held_by_agent(isrs: dict[str, Any] | None, invalid: set[str]) -> dict[str, dict[str, Held]]:
    """``{agent: {technique id: Held}}`` over every answer in force, in the answers' order."""
    refused = refused_technique_ids(isrs, invalid)
    out: dict[str, dict[str, Held]] = {}
    for name, isr in (isrs or {}).items():
        claims = _held_claims(isr)
        findings: dict[str, list[float | None]] = {}
        for finding in getattr(isr, "findings", None) or []:
            confidence = _as_confidence(getattr(finding, "confidence", None))
            for raw in getattr(finding, "technique_ids", None) or []:
                tid = str(raw).strip().upper()
                if tid not in refused:
                    findings.setdefault(tid, []).append(confidence)
        agent = out.setdefault(str(getattr(isr, "agent_id", "") or name), {})
        for tid in dict.fromkeys([*claims, *findings]):
            numbers, earlier = claims.get(tid, ([], False))
            if earlier and tid in findings:
                # The answer names it now, on a finding: that is its statement.
                numbers, earlier = [], False
            given = set(numbers)
            own = tuple(n for n in findings.get(tid, ()) if not numbers or n not in given)
            agent.setdefault(tid, Held(tuple(numbers), own, earlier))
    return out


def _source_facts(row: Any) -> str:
    """The sources a corroboration row traces its technique to, as the judge is told them.

    Each source is one ledger entry or sandbox item however many sources
    above name the technique from it (``validation.technique_sources``), and
    a row whose sources are all artefacts of the file says so, counting every
    source of the row and naming, right after that total, how many are cited
    for an absence. The sources
    its statements cite only to state an absence (``absence_sources``) are
    named apart from the traced ones, in the words every surface uses
    (``reporting.technique_evidence.absence_words``). ``""`` for a row that
    names no source.
    """
    from malspark.analysis.corroboration import support_sentence, support_unsettled
    from malspark.reporting.technique_evidence import absence_words, technique_absence_ids

    if not isinstance(row, dict) or not isinstance(row.get("sources"), list):
        return ""
    held = [str(x) for x in row["sources"]]
    if not held:
        return " [its statements cite no ledger entry or sandbox item]"
    absent = technique_absence_ids(row)
    apart = {source.lower() for source in absent}
    traced = [source for source in held if source.lower() not in apart]
    said: list[str] = []
    if traced:
        said.append(
            f"traced to {len(traced)} cited source(s), each counted once: {', '.join(traced)}"
        )
        independent = row.get("independent_sources")
        if isinstance(independent, int) and independent != len(traced):
            said.append(
                f"{independent} of them independent, sources reading one place counted once"
            )
    # The sentence counts every source of the row, as each surface states it,
    # and says right after its total how many of them are cited for an absence.
    sentence = support_sentence(
        str(row.get("support") or ""),
        row.get("source_kinds"),
        len(held),
        len(absent),
        unsettled=support_unsettled(row),
        shown=[str(entry) for entry in row.get("shown_in") or []],
    )
    if sentence:
        said.append(sentence)
    if absent:
        said.append(absence_words(absent))
    return " [" + "; ".join(said) + "]"


def summarise(
    isrs: dict[str, Any] | None,
    ledger: Sequence[Any] | None = None,
    traced: dict[str, Any] | None = None,
) -> str:
    """The evidence summary block, or "" when nothing named a technique.

    ``traced`` is the run's corroboration rows (``validation.corroboration``):
    with them, each line also states the ledger sources its technique traces
    to, a fact beside the sources that named it. A line says where a sandbox
    signature that names its technique is not counted (:func:`_left_to_others`), and
    where each that is names no process (:func:`_whose_act_unstated`).
    An agent's number is the one its answer in force holds (:class:`Held`).
    """
    rows = collect(isrs, ledger)
    if not rows:
        return ""

    lines = [
        "EVIDENCE SUMMARY — which sources named each technique, and how sure each one was.",
        "These are the sources' own numbers. Nothing here is combined or weighted; the",
        "verdict's confidence is yours to set.",
    ]
    held = _held_by_agent(isrs, invalid_technique_ids(ledger))
    others = _left_to_others(ledger)
    unstated = _whose_act_unstated(ledger, launch_ordered(ledger))
    shown = sorted(rows.items(), key=lambda item: (-len(item[1]), item[0]))
    for tid, sources in shown:
        rendered = "; ".join(
            f"{name} ({held[name][tid].words()})" if confidence is not None else name
            for name, confidence in sources
        )
        lines.append(
            f"- {technique_label(tid)}: {len(sources)} source(s) — {rendered}"
            + _source_facts((traced or {}).get(tid))
            # A tool another row of which names the technique is counted.
            + (OTHERS_NOT_COUNTED if others.get(tid, set()) - {n for n, _ in sources} else "")
            + (WHOSE_ACT_NOT_SAID if tid in unstated else "")
        )
    return "\n".join(lines)


def collect(
    isrs: dict[str, Any] | None, ledger: Sequence[Any] | None = None
) -> dict[str, list[tuple[str, float | None]]]:
    """``{technique_id: [(source, its own confidence or None), ...]}``.

    A tool entry carries no confidence of its own — a capa rule either matched
    or it did not — so its second element is ``None`` rather than a number
    invented to fill the column. An agent's is the highest number its answer in
    force gives the technique (:class:`Held`).
    """
    rows: dict[str, list[tuple[str, float | None]]] = {}
    seen: dict[str, set[str]] = {}

    def add(tid: str, source: str, confidence: float | None) -> None:
        if not TECHNIQUE_ID_EXACT_RE.match(tid):
            return
        if source in seen.setdefault(tid, set()):
            return
        seen[tid].add(source)
        rows.setdefault(tid, []).append((source, confidence))

    invalid = invalid_technique_ids(ledger)
    for source, techniques in _held_by_agent(isrs, invalid).items():
        for tid, stated in techniques.items():
            add(tid, source, stated.confidence)

    ordered = launch_ordered(ledger)
    for entry in ledger or []:
        if asserting_source(entry) is None:
            continue
        tool = bare_name(getattr(entry, "tool", ""))
        # Sorted: the order rows are first added in is the order the judge's
        # credit question lists a parent's sources in.
        for tid in sorted(asserted_techniques(entry, ordered)):
            if tid not in invalid:
                add(tid, tool, None)

    return rows


# The consumer tables of ``builtin_declarations.CONSUMER_KINDS`` read here: a
# signature rule scan, whose matches carry the rule's own strings, and the API
# catalogue, whose rows are associations.
_SIGNATURE_RULES = "evidence_summary.yara_rule_strings"
_API_CATALOGUE = "evidence_summary.catalogue_associations"
# An answer that says what something is rather than reading the sample
# (``evidence_roots``'s reference tools): the kind that says an id is no technique.
_ID_REFERENCE = "evidence_roots._REFERENCE_TOOLS"


def yara_rule_strings(ledger: Sequence[Any] | None) -> dict[str, list[dict[str, Any]]]:
    """``{technique_id: [{"rule": name, "strings": n, "source": layer}, ...]}`` for the
    signature rules that assert one.

    ``strings`` is how many of the rule's own strings matched — distinct
    identifiers, not offsets — which is what a reader needs to weigh a
    technique a rule alone put in the report: one string in a large file is a
    different finding from a rule whose whole condition matched. ``source`` is
    the name the corroboration row gives the asserting tool
    (:func:`asserting_source`), so each row is read with the layer that matched
    it; a row of an entry that asserts no technique carries none and is read
    under the shipped signature-rule label, as a stored row is. Read from the
    scan's structured answer as the tool wrote it.
    """
    found: dict[str, list[dict[str, Any]]] = {}
    for entry in ledger or []:
        if not reads_as(entry, _SIGNATURE_RULES):
            continue
        # An entry whose declaration asserts no technique gives no layer: its
        # rows are read as a stored row is, under the shipped signature-rule
        # label (``corroboration._rule_row_layers``), as they always were.
        layer = asserting_source(entry)
        structured = getattr(entry, "structured", None)
        matches = structured.get("matches") if isinstance(structured, dict) else None
        for match in matches or []:
            if not isinstance(match, dict) or not asserts_of_the_sample(match):
                continue
            raw_meta = match.get("meta")
            meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
            identifiers = {
                str(item.get("identifier") or "")
                for item in match.get("strings") or []
                if isinstance(item, dict)
            } - {""}
            for tid in technique_ids_in(meta.get("technique_id")):
                rows = found.setdefault(tid, [])
                row: dict[str, Any] = {
                    "rule": str(match.get("rule") or ""),
                    "strings": len(identifiers),
                }
                if layer:
                    row["source"] = layer
                if row not in rows:
                    rows.append(row)
    return found


def unverified_claim_ids(isr: Any) -> set[str]:
    """The technique ids ``isr``'s own claims carry flagged as not in the catalogue.

    The analyst was told the id is not a technique and kept it
    (``technique_id_valid=False``); the same id named in a finding is the
    same unverified id (``refused_technique_ids``).
    """
    return {
        str(getattr(claim, "technique_id", "") or "").strip().upper()
        for claim in getattr(isr, "claims", None) or []
        if getattr(claim, "technique_id", None) and not getattr(claim, "technique_id_valid", True)
    }


def refused_technique_ids(isrs: dict[str, Any] | None, invalid: set[str]) -> set[str]:
    """The ids no finding is counted under: ``invalid``, and every id any claim flagged.

    Whether an id is a technique is a fact about the id, not about the analyst
    who wrote it: one analyst's claim flagged as not in the catalogue makes the
    id unverified in every finding of the run.
    """
    refused = set(invalid)
    for isr in (isrs or {}).values():
        refused |= unverified_claim_ids(isr)
    return refused


def invalid_technique_ids(ledger: Sequence[Any] | None) -> set[str]:
    """Every id a ledger entry of this run answered as not a technique.

    A reference tool's answer says ``valid: false`` beside the id or lists the
    id under ``invalid`` (read for entries of a tool declared as a reference
    only). An id any such source marks invalid is never counted as asserted,
    whichever rule named it.
    """
    found: set[str] = set()
    for entry in ledger or []:
        structured = getattr(entry, "structured", None)
        if not isinstance(structured, dict):
            continue
        # Only a tool declared as a reference answers what an id is. Any other
        # entry's ``valid`` or ``invalid`` key is a field of its own answer (a
        # sample's data, a signature check), not a verdict on a technique id.
        if not reads_as(entry, _ID_REFERENCE):
            continue
        if structured.get("valid") is False:
            tid = str(structured.get("technique_id") or "").strip().upper()
            if tid:
                found.add(tid)
        for row in structured.get("invalid") or []:
            if isinstance(row, dict):
                tid = str(row.get("id") or "").strip().upper()
                if tid:
                    found.add(tid)
    return found


def catalogue_associations(ledger: Sequence[Any] | None) -> dict[str, list[str]]:
    """``{technique_id: [tool]}`` for the rules the import set cleared.

    ``tool`` is the catalogue tool's own name, as the entry that associated
    the technique first recorded it (the pack's ``api_capability``).
    Reference, not evidence: the table says these APIs are listed under the
    technique, and a reader may weigh that; nothing counts it as a source.
    """
    out: dict[str, list[str]] = {}
    for entry in ledger or []:
        if not reads_as(entry, _API_CATALOGUE):
            continue
        tool = bare_name(getattr(entry, "tool", ""))
        for hit in api_capability_hits(getattr(entry, "structured", None)):
            out.setdefault(hit["technique_id"], [tool])
    return out


def _as_confidence(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _technique_ids(structured: Any, depth: int = 0) -> set[str]:
    """Every ATT&CK id a tool result asserts, in the shapes the tools emit.

    capa writes ``attck`` as a list of decorated strings, a Sigma match
    writes ``tags`` like ``attack.t1055.012``, the LOLBin table and the
    API-to-technique rules write a bare ``technique_id``; all three are read
    as they are written (``analysis.technique_ids``). Nothing outside those
    keys counts, so a technique quoted in a description is not an assertion.
    """
    if depth > 6:
        return set()
    found: set[str] = set()
    if isinstance(structured, dict):
        for key, value in structured.items():
            if key in ("technique_id", "attck", "technique_ids"):
                found.update(technique_ids_in(value))
            elif key == "tags":
                found.update(sigma_technique_ids({"tags": value}))
            else:
                found |= _technique_ids(value, depth + 1)
    elif isinstance(structured, list):
        for item in structured:
            found |= _technique_ids(item, depth + 1)
    return found
