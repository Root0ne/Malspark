"""Build an extended STIX 2.1 Bundle from a ``MalwareReport``.

The judge node already emits a minimal Bundle (Malware + AttackPattern +
Relationship). This renderer takes that bundle as a starting point and
augments it with the richer SDO set required by downstream CTI tooling:

  - ``Identity`` for Malspark itself (the report producer)
  - ``Indicator`` for every typed IOC (file hash, domain, IP, URL, mutex)
  - ``ObservedData`` snapshots of the sandbox process tree
  - ``Note`` containing the LLM-generated executive summary
  - ``Report`` top-level container with object_refs to every member

The renderer is additive but for one set: the judge's attack-patterns are
replaced by one per technique in ``report.ttp_mappings``, so the bundle names
the techniques the report names, with stable ids and an ATT&CK reference on
each. The export's own malware object, minted where the run states malware or a
family and the judge wrote none (:func:`mints_malware_object`), carries the
category and the types it names (:func:`with_category_types`).
Everything else the judge emitted is preserved as-is; where its malware object
lacks a type the category names, the report says so
(``prose_decisions``). Producing this
bundle is side-effect free; callers serialise it via ``model_dump(mode="json")``.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import re
import uuid
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple

from malspark.agents._indicator_denylists import (
    COMPILE_ARTIFACT_RE,
    FOREIGN_CLASS_REF_RE,
    HASH_HEX_LENGTHS,
    IOC_FILE_EXTENSIONS,
    IOC_OS_RESOURCE_PREFIXES,
    first_holders,
    malformed_hash_in,
    on_a_denied_url_host,
    runs_read_alike,
    whole_path_in,
    whole_path_starts,
    whole_value_in,
    whole_value_starts,
)
from malspark.agents.answer_blocks import read_apart, texts_in
from malspark.agents.run_evidence_corpus import read_apart_of_entry
from malspark.analysis.corroboration import support_sentence, support_unsettled
from malspark.analysis.technique_ids import written_technique_id
from malspark.core.builtin_declarations import OBSERVING_KINDS
from malspark.core.logger import logger
from malspark.core.previous_name import PREVIOUS_NAME
from malspark.core.tool_declarations import select
from malspark.extractors.network_extractor import (
    address_as_a_host,
    address_is_publishable,
    background_host_category,
    background_name_category,
    corroboration_reason,
    example_domain,
    host_failure,
    host_is_public,
    host_rides_a_url,
    ip_corroboration_reason,
    is_public_resolver,
    is_shared_hosting_tenant,
    is_well_known_benign_host,
    quoted_host_text,
    tor_hidden_service,
    url_corroboration_reason,
    url_failure,
    url_host,
    without_port,
)
from malspark.pipeline.asked_values import asked_texts, without_the_question
from malspark.pipeline.events import safe_finding_value
from malspark.reporting import tool_kinds
from malspark.reporting.call_bindings import (
    BOUND_SOURCE,
    BROWSER_LIKE,
    carries_its_own_token,
    distinctive_user_agent_token,
    reads_as_a_browser_user_agent,
)
from malspark.reporting.dedupe import (
    REGISTRY_KINDS,
    distinct_processes,
    full_hive,
    hive_spellings,
    indicator_fingerprint,
    process_identity,
    registry_record,
)
from malspark.reporting.export_gate import Naming, exported_family, names_the_withheld_family
from malspark.reporting.extracted_record import (
    EXTRACTED_SOURCE,
    ONLY_IN_A_TEXT,
    ROLE_REASONS,
    ExtractedOccurrence,
    extracted_addresses,
    extraction_kwargs,
)
from malspark.reporting.ledger_report import ANALYST_SECTION_SOURCES
from malspark.reporting.models import (
    EmulatedStrings,
    MalwareReport,
    ProcessNode,
    RecoveredValue,
    SecondSourceRead,
    stated_family,
)
from malspark.reporting.publish_parts import PublishAnswer, refused, told_whole
from malspark.reporting.stated_host_values import ANALYSIS_SOURCE as ANALYSIS_STATED_SOURCE
from malspark.reporting.stated_host_values import SETTING_REASON, listed_only
from malspark.reporting.technique_evidence import (
    evidence_note,
    technique_evidence_ids,
    technique_sandbox_items,
)
from malspark.schemas.isr_models import (
    JUDGE_UNCONFIRMED_TECHNIQUE_MARKER,
    is_judge_unconfirmed,
)
from malspark.schemas.judgement import (
    MALWARE_VERDICT,
    indicator_type_for,
    publication_for,
    verdict_word,
)
from malspark.schemas.sandbox_report import (
    LINEAGE_STORED_MARKED_BY,
    PLACED_OUTSIDE,
    PLACED_UNSTATED,
    PROCESS_TASK_KEY,
    SAMPLE_TREE_KEY,
    TRAFFIC_PROCESS_KEY,
    ProcessTrees,
    placement_by_task,
    sample_process_trees,
)
from malspark.schemas.stix_models import (
    ATTACK_PATTERN_NAMESPACE,
    EVIDENCE_NOTE_PROPERTY,
    EVIDENCE_REFS_PROPERTY,
    KNOWN_KILL_CHAINS,
    OBSERVED_IN_PROPERTY,
    PROPERTY_NOT_CARRIED_CODE,
    SAMPLE_TREE_PROPERTY,
    SCO_NAMESPACE,
    STIX_ID_NAMESPACE,
    AttackPattern,
    Bundle,
    Directory,
    File,
    Identity,
    Indicator,
    Malware,
    Note,
    ObservedData,
    Process,
    Relationship,
    Report,
    STIXObject,
    _Observable,
    attack_pattern_id,
    crediting_only,
    json_canonical,
    produced_by,
    spelled_as,
    tlp_marking,
)
from malspark.schemas.stix_pattern import (
    object_path_problems,
    pattern_refusal,
    read_comparisons,
    stray_backslash_values,
    unknown_object_types,
    with_comparisons,
    with_values,
)
from malspark.tools.call_sites import passed_to_words
from malspark.tools.strings import _KNOWN_TLDS, CUT_QUOTED, URL_MAY_END_EARLIER
from malspark.utils.written_forms import json_strings, written_forms

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# What the truncation ledger files the integrity pass's second run under: a
# relationship the indicator cap left pointing at nothing.
CAP_ORPHAN_REASON = "cap_orphan"

# What the run summary calls a judge object this export declined to carry. Each
# says what is not in the bundle and why; nothing is rewritten, and the judge's
# own bundle keeps the object.
MALWARE_UNDER_BENIGN_CODE = "stix.malware_object_under_benign"
# One endpoint question, one code. A URL, a name and an address that fail the
# same host question are one class of decline, so a reader filtering on the
# code finds that class under one name. The kind is in the sentence, where it
# says something.
UNPUBLISHABLE_ENDPOINT_CODE = "stix.unpublishable_endpoint"
# What a stored run may carry for the decision ``stix.unpublishable_endpoint``
# names. Nothing is migrated: a stored row is what that run recorded. The
# console reads these as the same decision, and
# ``apps/web/src/lib/validationRows.ts`` holds the list it reads them from.
LEGACY_UNPUBLISHABLE_CODES = ("stix.unpublishable_url", "stix.unpublishable_domain")
# A ``created_by_ref`` naming an identity the bundle does not hold, which the
# export replaced with this platform's identity.
UNPUBLISHABLE_PRODUCER_CODE = "stix.unpublishable_producer"
# A judge credit naming an agent that did not name the technique, which the
# judge was asked about (``stix.credit_without_claim``) and kept.
UNPUBLISHABLE_CREDIT_CODE = "stix.unpublishable_credit"
# A judge object without a property the standard requires of it — a malware
# object with no ``is_family``, a file with neither ``hashes`` nor ``name`` —
# that the judge was asked about and kept absent. Published, the bundle is one a
# consumer may refuse; filled in, it says something the judge did not.
UNPUBLISHABLE_OBJECT_CODE = "stix.unpublishable_object"
# An indicator over something that is not an endpoint: a mailbox that is not
# one, a file name that names a directory or a root.
UNPUBLISHABLE_ARTEFACT_CODE = "stix.unpublishable_artefact"
# A ledger id the run's record cites for an exported object that the run's
# ledger does not hold. The export writes only ids a reader can follow.
EVIDENCE_REF_NOT_IN_LEDGER_CODE = "stix.evidence_ref_not_in_ledger"
# A digest literal that is not a digest of the algorithm it is written under.
MALFORMED_HASH_CODE = "stix.malformed_hash"
# A pattern over an object type STIX does not have, which the judge was asked
# about under ``stix.unknown_observable_type`` and kept. This row is the
# export's decision rather than the judge's answer, so it has a code of its own.
UNPUBLISHABLE_PATTERN_CODE = "stix.unpublishable_pattern"
# A judge indicator naming a value the one publish rule refuses — a host only
# the file's strings carry, a command line. Not exported, recorded, and
# unchanged in the judge's own bundle; the IOC table and /iocs print the same
# answer for the value.
UNPUBLISHED_VALUE_CODE = "stix.indicator_not_published"
# A family stated on no evidence of the run (``export_gate``): none is cited, or only
# ids its evidence index does not hold. The report names it with what was cited; no
# exported object is named for it, a judge's malware object that carries its name included,
# and no text of the judge's or summary that names it is exported.
FAMILY_WITHOUT_EVIDENCE_CODE = "stix.family_without_evidence"

# The sources whose rows are worth a recorded decline. Something a sandbox
# watched, an agent wrote down or the judge asserted is an observation, and a
# reader is owed a sentence when one does not reach the export. A string
# sweep's own output is not: it produces up to forty rows a run that were never
# going to be published, and forty unresolved findings nobody can act on bury
# the ones somebody can.
_OBSERVED_SOURCES = ("sandbox", "analyst", "judge")

# Comparison operators whose right-hand side is not an endpoint: a regular
# expression, a wildcard shape, a subnet. The value cannot be asked the host
# question, so the indicator is declined for that reason and not for a reason
# that would be untrue of it.
_UNREADABLE_OPERATORS = ("matches", "like", "issubset", "issuperset")

# The object paths whose value this export can ask a validity question about:
# the four endpoints a consumer would act on, the mailbox and the file name. A
# pattern over any other STIX type is carried as the judge wrote it — there is
# no true question to ask of it, and inventing one would decline an object for
# a reason that is not so. A pattern over a type STIX does not have is a
# different case and is declined before this table is read: ``ipv-addr`` is
# not an unasked path, it is an address the endpoint question never saw.
_DIRECT_PATHS = {
    "url:value": "url",
    "domain-name:value": "domain-name",
    "ipv4-addr:value": "ipv4-addr",
    "ipv6-addr:value": "ipv6-addr",
    "email-addr:value": "email-addr",
    "file:name": "file",
}

# A value reached through a reference carries the referenced object's own
# value: ``network-traffic:dst_ref.value`` is the address the traffic went to
# and ``domain-name:resolves_to_refs[*].value`` is what the name resolved to.
# Either could be a name or an address, so both questions are asked of it.
#
# These three references from these two owners, and no others. A reference is
# not an endpoint by itself — ``email-message:from_ref.value`` is a mailbox and
# ``network-traffic:src_payload_ref`` points at an artefact — and asking either
# of them the host question would decline an object for a reason that is not
# so, which is the thing the checked set exists to avoid.
_ENDPOINT_KIND = "endpoint"
_REFERENCE_OWNERS = ("network-traffic", "domain-name")
_REFERENCE_STEP_RE = re.compile(r"(?:^|\.)(?:src_ref|dst_ref|resolves_to_refs)\.")

# A hardware address, which is a legal target of ``src_ref`` and ``dst_ref``
# and is not a host. There is no true host question to ask of one, so it is
# carried as the judge wrote it rather than declined with a sentence about
# names and addresses that could exist outside the analysed network.
_MAC_ADDRESS_RE = re.compile(r"^[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}$", re.IGNORECASE)

# A list step inside an object path says which element, never what the value is.
_INDEX_STEP_RE = re.compile(r"\[[^\]]*\]")

# What each kind is called in a recorded decline, and which code the decline is
# filed under: one code for an endpoint no export may carry, one for an
# indicator over something that is not an endpoint at all.
_OBJECT_TYPE_WORDS = {
    "url": "URL",
    "domain-name": "domain",
    "email-addr": "e-mail address",
    "file": "file name",
    _ENDPOINT_KIND: "endpoint",
}
_DECLINE_CODES = {
    "email-addr": UNPUBLISHABLE_ARTEFACT_CODE,
    "file": UNPUBLISHABLE_ARTEFACT_CODE,
}


def _record_indicator_cap(ledger: Any | None, *, removed: int) -> None:
    """Tell the truncation ledger what the cap spent. Never raises.

    The cap is the one place a bundle loses objects that the integrity pass
    does not account for, so without this the ledger's reasons stop short of
    the bundle.
    """
    if ledger is None:
        return
    try:
        ledger.record_indicator_cap(removed=removed)
    except Exception:  # noqa: BLE001 — telemetry must never break an export
        return


# The times a judge writes about the run, which the export does not carry.
_JUDGE_RUN_TIMES = ("valid_until", "first_seen", "last_seen", "start_time", "stop_time")


def _wrote_valid_from(obj: Any, stamp: datetime) -> bool:
    """Whether the judge wrote an indicator's ``valid_from``, or the model's clock filled it.

    A stored bundle states both alike, since the property is required. The
    clock's value has a part of a second and falls within the run; a model
    writes whole seconds, or a date it copied.
    """
    at = obj.valid_from
    at = at if at.tzinfo is not None else at.replace(tzinfo=UTC)
    return bool(at.microsecond == 0 or abs(stamp - at) > timedelta(days=1))


class Declined(tuple[str, str]):
    """One thing the export left out: ``(code, sentence)``, and who wrote it down.

    A pair, so every reader that unpacks ``code, why`` still does. ``by`` is the
    producer of the object that was declined: the judge for the judge's own
    objects, and for a row of the report's network block the source that
    recorded it — a sandbox, an analyst. Those rows used to be filed under the
    judge, which wrote none of them.
    """

    by: str

    def __new__(cls, code: str, why: str, *, by: str | None = "judge") -> Declined:
        row = super().__new__(cls, (code, why))
        row.by = str(by or "judge")
        return row


def impossible_host_sentence(value: str, whose: str) -> str:
    """The recorded sentence for a URL no host could ever answer for.

    The reason is the rule's own (:func:`url_failure`), naming the step that
    refused it. A value with no ``://`` is told how a host is written, whichever
    reason it is given. Asked about a URL the rule does not refuse, which no
    caller does, it says what it said before the rule gave reasons.
    """
    failure = url_failure(value)
    if "://" not in str(value):
        reason = failure or (
            "it is not a URL — it has no scheme — so there is no host in it to ask about"
        )
        hint = "; a host is written as domain-name:value"
    else:
        reason = failure or (
            "its host is not a name or address that could exist outside the analysed network"
        )
        hint = ""
    return (
        f"the URL indicator for {safe_finding_value(value)!r} is not in the exported bundle: "
        f"{safe_finding_value(reason, whole=True)}{hint}. It is unchanged in {whose}."
    )


def unpublishable_endpoint_sentence(
    value: str, kind_words: str, whose: str, *, reason: str = ""
) -> str:
    """The recorded sentence for an endpoint no export may carry, left where it is.

    ``reason`` is the host test's (:func:`host_failure`) where that test refused
    the value; an address the address question refused is said to be that.
    """
    why = (
        f"it fails the host test: {safe_finding_value(reason, whole=True)}"
        if reason
        else "it is not a name or address that could exist outside the analysed network"
    )
    return (
        f"the {kind_words} indicator for {safe_finding_value(value)!r} is not in the exported "
        f"bundle: {why}. It is unchanged in {whose}."
    )


def unreadable_endpoint_sentence(value: str, kind_words: str, whose: str) -> str:
    """The recorded sentence for a comparison this code cannot read an endpoint from."""
    return (
        f"the {kind_words} indicator for {safe_finding_value(value)!r} is not in the exported "
        f"bundle: the pipeline could not read the pattern's endpoint, so it could not ask whether "
        f"this export may carry it. It is unchanged in {whose}."
    )


def shaped_endpoint_sentence(value: str, kind_words: str, operator: str) -> str:
    """The recorded sentence for an endpoint written as a shape rather than a value."""
    return (
        f"the {kind_words} indicator for {safe_finding_value(value)!r} is not in the exported "
        f"bundle: it compares with {safe_finding_value(operator.upper())}, which names every "
        "endpoint that fits it rather than one, so this export could not ask whether it may "
        "carry the endpoint. It is unchanged in the judge's own bundle."
    )


def not_an_address_sentence(value: str) -> str:
    """The recorded sentence for a mailbox that is not one, left where it is.

    The reason is the test that refused it (:func:`email_failure`).
    """
    return (
        f"the e-mail indicator for {safe_finding_value(value)!r} is not in the exported bundle: "
        f"{safe_finding_value(email_failure(value), whole=True)}. It is unchanged in the "
        f"judge's own bundle."
    )


def not_a_file_sentence(value: str) -> str:
    """The recorded sentence for a file name that names a place, not a file."""
    return (
        f"the file indicator for {safe_finding_value(value)!r} is not in the exported bundle: it "
        f"names a directory or a root rather than a file, and a consumer matching on file:name "
        f"cannot act on one. It is unchanged in the judge's own bundle."
    )


def malformed_hash_sentence(algorithm: str, value: str) -> str:
    """The recorded sentence for a digest that is not one of its algorithm."""
    expected = HASH_HEX_LENGTHS.get(str(algorithm).strip().upper())
    length = f"{expected} hexadecimal characters" if expected else "the algorithm's own length"
    named = safe_finding_value(algorithm)
    return (
        f"the {named} indicator for {safe_finding_value(value)!r} is not in the exported "
        f"bundle: {named} is {length}, and a consumer matching on it will never match this "
        f"value. It is unchanged in the judge's own bundle."
    )


def unknown_observable_type_sentence(pattern: str, types: list[str]) -> str:
    """The recorded sentence for a pattern over a type STIX does not have."""
    named = ", ".join(repr(safe_finding_value(t)) for t in types)
    return (
        f"the indicator {safe_finding_value(pattern)!r} is not in the exported bundle: it "
        f"compares {named}, which is not a STIX Cyber-observable type, so no consumer holds "
        "an object it could match and this export could not ask whether it may carry the "
        "value. It is unchanged in the judge's own bundle."
    )


def unknown_object_path_sentence(pattern: str, problems: list[str]) -> str:
    """The recorded sentence for a pattern over a path its type does not have."""
    return (
        f"the indicator {safe_finding_value(pattern)!r} is not in the exported bundle: "
        f"{safe_finding_value('; '.join(problems))}, so the pattern matches nothing a consumer "
        "holds. It is unchanged in the judge's own bundle."
    )


def stray_backslash_sentence(pattern: str, values: list[str]) -> str:
    """The recorded sentence for a pattern whose value writes a backslash the grammar refuses."""
    named = "a value" if len(values) == 1 else f"{len(values)} values"
    return (
        f"the indicator {safe_finding_value(pattern)!r} is not in the exported bundle: it "
        f"quotes {named} with a backslash a STIX pattern cannot read — inside a quoted value "
        "the grammar escapes only the quote and the backslash — so a consumer's parser would "
        "refuse the whole pattern. It is unchanged in the judge's own bundle."
    )


def _unasked_findings(report: Any, code: str) -> list[str]:
    """The run's unresolved judge findings under ``code`` the judge was never shown.

    Read from ``run_summary.validation.unresolved``, where a finding the answer
    to the judge's only retry raised first is recorded ``"asked": "false"``.
    Each is its ``subject`` — the technique a credit is for, the malware
    object's name — and, for a row stored before rows carried one, its message.
    """
    summary = getattr(report, "run_summary", None)
    validation = summary.get("validation") if isinstance(summary, dict) else None
    rows = validation.get("unresolved") if isinstance(validation, dict) else None
    return [
        str(row.get("subject") or row.get("message") or "")
        for row in rows or []
        if isinstance(row, dict)
        and row.get("code") == code
        and str(row.get("agent") or "judge") == "judge"
        and str(row.get("asked") or "") == "false"
    ]


def _names_the_technique(sentence: str, technique: str) -> bool:
    """Whether ``sentence`` names ``technique`` as an id of its own, not a prefix."""
    return bool(re.search(rf"(?<![\w.]){re.escape(technique)}(?![\w.]\w)", sentence))


def _without_unconfirmed_credit(
    obj: Any, credit: Any, *, asked: bool = True
) -> tuple[Any, Declined]:
    """A copy of a judge relationship carrying only the credits a source stands behind.

    ``asked`` is whether the judge was shown the credit question. The sentence
    says which: "kept the credit when asked" of a credit it was never asked
    about is a statement the run's record does not support. Why it was not
    asked (no turn left, or ``validation.feedback`` set to ``record_only``) is
    the run record's to say: a stored run is exported again under other
    settings.
    """
    from malspark.pipeline.validation import credited_agents

    kept = [name for name in credited_agents(obj) if name not in credit.uncredited]
    copy = crediting_only(obj, kept)
    names = ", ".join(repr(safe_finding_value(n)) for n in credit.uncredited)
    what_the_judge_did = (
        "the judge kept the credit when asked" if asked else "the judge was not asked about it"
    )
    return copy, Declined(
        UNPUBLISHABLE_CREDIT_CODE,
        f"the credit to {names} for {safe_finding_value(credit.technique)} is not in the "
        f"exported bundle: no source by that name named the technique in this run, and "
        f"{what_the_judge_did}. It is unchanged in the judge's own bundle.",
    )


def _missing_what_the_standard_requires(obj: Any, unasked: Sequence[str] = ()) -> str:
    """The recorded sentence for a judge object the standard refuses as written, or ``""``.

    ``unasked`` is the run's ``stix.is_family_missing`` findings the judge was
    never shown; the sentence says it was asked only when it was, and not why
    it was not (:func:`_without_unconfirmed_credit`).
    """
    kind = str(getattr(obj, "type", "") or "")
    label = safe_finding_value(getattr(obj, "name", "") or getattr(obj, "id", ""))
    if kind == "malware" and getattr(obj, "is_family", None) is None:
        named = f"{safe_finding_value(str(getattr(obj, 'name', '') or '').strip())!r}"
        what_the_judge_did = (
            "the judge was not asked about it"
            if any(
                said == str(getattr(obj, "name", "") or "").strip() or named in said
                for said in unasked
            )
            else "the judge kept it absent when asked"
        )
        return (
            f"the malware object {label!r} is not in the exported bundle: it does not say "
            f"is_family, which STIX requires, and {what_the_judge_did}. The "
            "export stands the platform's own sample object in for it, and the judge's "
            "relationships that named it move onto that object unchanged. It is unchanged "
            "in the judge's own bundle."
        )
    if kind == "file" and not getattr(obj, "hashes", None) and not getattr(obj, "name", None):
        return (
            f"the file {label!r} is not in the exported bundle: it has neither hashes nor "
            "name, and STIX needs one of them to say which file it is. It is unchanged in the "
            "judge's own bundle."
        )
    if kind in _ABOUT_OBJECTS and not getattr(obj, "object_refs", None):
        return (
            f"the {kind} {safe_finding_value(getattr(obj, 'abstract', '') or label)!r} is not "
            "in the exported bundle: it names no object it is about, which STIX requires. It "
            "is unchanged in the judge's own bundle."
        )
    return ""


# The objects STIX defines as being about others, each of which must name at
# least one in ``object_refs``.
_ABOUT_OBJECTS = frozenset({"note", "opinion", "grouping", "report"})


def _names_nothing_sentence(obj: Any) -> str:
    """The recorded sentence for an object about others that names none of them."""
    kind = safe_finding_value(getattr(obj, "type", "") or "object")
    label = safe_finding_value(
        getattr(obj, "abstract", "") or getattr(obj, "name", "") or getattr(obj, "id", "")
    )
    return (
        f"the {kind} {label!r} is not in the exported bundle: every object it was about is "
        "outside this export, and STIX requires it to name at least one. It is unchanged in "
        "the judge's own bundle."
    )


def _names_any(obj: Any, ids: set[str]) -> bool:
    """Whether a relationship names one of ``ids`` at either end."""
    if not ids or getattr(obj, "type", "") != "relationship":
        return False
    return str(getattr(obj, "source_ref", "")) in ids or str(getattr(obj, "target_ref", "")) in ids


def _as_consumers_match_it(indicator: Indicator, report: Any) -> Indicator:
    """``indicator`` with the spellings of its pattern that match a conforming observation.

    Each registry key under its hive's full name, as STIX 2.1 writes it; a
    domain name without a port, which no name has; and one path naming a key
    and a value of it, where the run records it as that value
    (:func:`registry_places`), as the key and the value's name. Only that
    comparison is rewritten, so a qualifier and every other comparison stay as
    the judge wrote them; an operator other than ``=`` keeps its operand. A
    copy: the judge's bundle keeps what it wrote.
    """

    def _spelled(comparison: Any) -> str:
        if "matches" in comparison.operator:
            return str(comparison.literal)
        if comparison.path == _REGISTRY_KEY_PATH:
            return full_hive(comparison.literal)
        if comparison.path == "domain-name:value":
            return without_port(comparison.literal)
        return str(comparison.literal)

    comparisons = read_comparisons(indicator.pattern)
    # A key paired with the name it already ends in is named without it. By the
    # key's place: the same key may stand elsewhere in the pattern without one.
    paired = {
        key: comparisons[name].literal
        for name, key in _registry_pairs(indicator.pattern, comparisons).items()
    }

    def _written(place: int, comparison: Any) -> list[str]:
        if comparison.path != _REGISTRY_KEY_PATH:
            return []
        if place in paired:
            name = paired[place]
            key, _name, path = registry_record(comparison.literal, name)
            if path != comparison.literal.strip():
                return []
            return _value_comparisons(key, "")[:1]
        value = _recorded_value(report, comparison.literal)
        return _value_comparisons(value.key, value.name) if value is not None else []

    pattern = with_values(with_comparisons(indicator.pattern, _written), _spelled)
    if pattern == indicator.pattern:
        return indicator
    return spelled_as(indicator, pattern)


def _value_comparisons(key: str, name: str) -> list[str]:
    """The two comparisons a registry value is named by: its key, and its name under it."""
    return [
        f"{_REGISTRY_KEY_PATH} = '{_escape_stix(full_hive(key))}'",
        f"{_VALUE_NAME_PATH} = '{_escape_stix(name)}'",
    ]


def _onto(edge: Any, stood_in: set[str], stand_in: str) -> Any:
    """A copy of a judge relationship naming the stand-in where it named a declined object."""
    update = {
        key: stand_in
        for key in ("source_ref", "target_ref")
        if str(getattr(edge, key, "")) in stood_in
    }
    return edge.model_copy(update=update)


def replaced_producer_sentence(obj: Any, named: str) -> str:
    """The recorded sentence for a producer the bundle does not hold, replaced."""
    kind = safe_finding_value(getattr(obj, "type", "") or "object")
    label = safe_finding_value(getattr(obj, "name", "") or getattr(obj, "id", ""))
    return (
        f"the {kind} {label!r} names {safe_finding_value(named)!r} as its producer, an "
        "identity this bundle does not hold, so the export names this platform's identity "
        "instead. It is unchanged in the judge's own bundle."
    )


def unpublishable_domain_sentence(fqdn: str) -> str:
    """The recorded sentence for a name somebody watched that no export may carry.

    The reason is the host test's (:func:`host_failure`).
    """
    return (
        f"the domain indicator for {safe_finding_value(fqdn)!r} is not in the exported bundle: it "
        f"fails the host test: {safe_finding_value(host_failure(fqdn), whole=True)}. The report's "
        "network block keeps the row with the source that saw it."
    )


def minted_indicator_type(verdict: Any, *, suspicious: bool = False) -> str:
    """What one indicator this pipeline mints claims, for the verdict published.

    One function for every kind, because the answer is one answer: an endpoint
    or an artefact found in a run is a claim about that run, and a run that
    concluded the sample is benign publishes no indicator saying otherwise. The
    sample's own hash indicator is the verdict's word exactly
    (:func:`indicator_type_for`); everything else is that word softened by one
    step unless the row itself was flagged, because nothing but the verdict
    entitles this export to say "malicious activity".

    ``malicious-activity`` used to be the default for a URL and for every
    string row, so a Benign export told every blocklist that ten SSH algorithm
    identifiers were malicious.

    ``benign`` is the sample's own word and is not lent to anything else: a
    host a benign sample talked to is not thereby a benign host, and this
    export has no standing to say it is.
    """
    if suspicious and indicator_type_for(verdict) == "malicious-activity":
        return "malicious-activity"
    return "anomalous-activity"


def _observed(source: Any) -> bool:
    """Whether this row is somebody's observation rather than a string sweep's."""
    return str(source or "").strip().lower() in _OBSERVED_SOURCES


def _checked_kind(object_type: str, prop: str) -> str:
    """Which validity question this export can ask at this object path, or ``""``.

    Structural, in one place: a key quoted inside a path is the reader's
    business and a property is either one this export can ask about or one it
    carries as written. It used to be decided here by ``prop != "name"``, which
    reads the ``'MD5'`` of ``file:hashes.'MD5'`` as a file name's neighbour
    rather than as the key it is, and left the object types of every reference
    path out of the question entirely.
    """
    steps = _INDEX_STEP_RE.sub("", prop)
    direct = _DIRECT_PATHS.get(f"{object_type}:{steps}")
    if direct is not None:
        return direct
    if (
        object_type in _REFERENCE_OWNERS
        and steps.endswith(".value")
        and _REFERENCE_STEP_RE.search(steps)
    ):
        return _ENDPOINT_KIND
    return ""


def _pattern_endpoints(pattern: str) -> list[tuple[str, str, str, bool]]:
    """Every ``(kind, literal, operator, readable)`` a checked comparison names.

    A STIX pattern is not one comparison. ``[a] OR [b]``, an ``AND`` of two
    object paths and an ``IN`` list of several values are all one pattern with
    several endpoints in it, and an indicator is exported or not as a whole, so
    the caller answers for all of them.
    ``malspark.schemas.stix_pattern`` is what reads the syntax, here and in the
    validator both; what is kept here is this export's own question — which
    paths it has something true to ask about.
    """
    found: list[tuple[str, str, str, bool]] = []
    for comparison in read_comparisons(pattern):
        kind = _checked_kind(comparison.object_type, comparison.prop)
        if not kind:
            # An unreadable comparison names no path, so nothing says which
            # question to ask of it; it is declined rather than carried.
            if not comparison.readable:
                found.append((_ENDPOINT_KIND, comparison.literal, comparison.operator, False))
            continue
        found.append((kind, comparison.literal, comparison.operator, comparison.readable))
    return found


def _endpoint_is_readable(operator: str) -> bool:
    """Whether the right-hand side of this comparison is an endpoint at all."""
    return not any(word in operator for word in _UNREADABLE_OPERATORS)


def domain_failure(value: Any) -> str:
    """Why ``value`` is no domain name that could exist, ``""`` when it is one.

    An address passes the host test and is no name: a consumer matching a
    domain on it matches nothing. It is published as the address it is.
    """
    if address_as_a_host(value):
        return f"{quoted_host_text(str(value).strip())} is an address, not a domain name"
    # A request's host may carry its port, which is no part of the name.
    return host_failure(without_port(value))


def _endpoint_is_publishable(kind: str, literal: str) -> bool:
    """Whether an export could carry this value at all, whoever wrote it down.

    The validity question only — could this be the thing it claims to be. Who
    recorded the row is the corroboration question's business and is not asked
    here; the judge's own assertion is a source, and asking it would answer
    trivially.
    """
    if kind == "url":
        return url_failure(literal) == ""
    if kind == "domain-name":
        return domain_failure(literal) == ""
    if kind == "email-addr":
        return email_is_publishable(literal)
    if kind == "file":
        return path_names_a_file(literal)
    if kind == _ENDPOINT_KIND:
        # A reference's value is whichever of the three it happens to be, so it
        # is asked the question that fits what is written, and a hardware
        # address is asked none of them.
        text = str(literal).strip()
        if _MAC_ADDRESS_RE.match(text):
            return True
        try:
            ipaddress.ip_address(text.strip("[]"))
        except ValueError:
            return host_is_public(literal)
    # The judge asserting an address is somebody observing it, so a private one
    # it cites out of the sandbox's own evidence is lateral movement and stays.
    # Loopback, unspecified, documentation, multicast and broadcast never are.
    return address_is_publishable(literal, "judge")


def _host_test_reason(kind: str, literal: str) -> str:
    """The host test's reason where :func:`_endpoint_is_publishable` asks it, else ``""``."""
    if kind == "domain-name":
        return domain_failure(literal)
    if kind == _ENDPOINT_KIND:
        try:
            ipaddress.ip_address(str(literal).strip().strip("[]"))
        except ValueError:
            return host_failure(literal)
    return ""


def _judge_indicator_problem(indicator: Indicator) -> tuple[str, str] | None:
    """Why this judge indicator is not exported, or ``None`` (:func:`pattern_problem`)."""
    return pattern_problem(indicator.pattern or "")


def pattern_problem(pattern: str) -> tuple[str, str] | None:
    """Why the export declines a judge indicator of this pattern, ``(code, sentence)``, or ``None``.

    The judge's objects go through the host question the deterministic rows do,
    and the answer for one that fails it is the one this pipeline gives
    everywhere else: not published, recorded, never rewritten. All three
    network kinds are asked, because the question is about the endpoint rather
    than about who wrote it down — a judge-written ``localhost`` or
    ``127.0.0.1`` is the same thing a consumer's blocklist cannot use as the
    one the network block already refuses.

    What is deliberately *not* asked is the corroboration half. The judge's own
    assertion is the source, so that half would answer trivially, and letting
    "the judge said so" count as a second source is a claim this code should
    not make on the judge's behalf. Whether any evidence holds a judge-written
    endpoint up is ``stix.ungrounded_indicator``'s question, and it is asked of
    every indicator the judge writes.
    """
    unknown = unknown_object_types(pattern)
    if unknown:
        return (
            UNPUBLISHABLE_PATTERN_CODE,
            unknown_observable_type_sentence(pattern, unknown),
        )
    wrong_paths = object_path_problems(pattern)
    if wrong_paths:
        return (UNPUBLISHABLE_PATTERN_CODE, unknown_object_path_sentence(pattern, wrong_paths))
    stray = stray_backslash_values(pattern)
    if stray:
        return (UNPUBLISHABLE_PATTERN_CODE, stray_backslash_sentence(pattern, stray))
    malformed = malformed_hash_in(pattern)
    refusal = "" if malformed is not None else pattern_refusal(pattern)
    if refusal:
        return (
            UNPUBLISHABLE_PATTERN_CODE,
            f"the indicator {safe_finding_value(pattern)!r} is not in the exported bundle: the "
            f"STIX pattern grammar refuses it ({safe_finding_value(refusal)}), so a consumer's "
            "parser would refuse it whole. It is unchanged in the judge's own bundle.",
        )
    malformed = malformed_hash_in(pattern)
    if malformed is not None:
        algorithm, literal = malformed
        return (MALFORMED_HASH_CODE, malformed_hash_sentence(algorithm, literal))
    for kind, literal, operator, read in _pattern_endpoints(pattern):
        readable = read and _endpoint_is_readable(operator)
        if readable and _endpoint_is_publishable(kind, literal):
            continue
        code = _DECLINE_CODES.get(kind, UNPUBLISHABLE_ENDPOINT_CODE)
        words = _OBJECT_TYPE_WORDS.get(kind, "address")
        if read and not readable:
            # Read whole, and written as a shape: a ``LIKE`` or ``MATCHES``
            # names every endpoint that fits it, which is not one the host
            # question can be asked of.
            return (code, shaped_endpoint_sentence(literal, words, operator))
        if not readable:
            return (code, unreadable_endpoint_sentence(literal, words, "the judge's own bundle"))
        if kind == "url":
            return (code, impossible_host_sentence(literal, "the judge's own bundle"))
        if kind == "email-addr":
            return (code, not_an_address_sentence(literal))
        if kind == "file":
            return (code, not_a_file_sentence(literal))
        return (
            code,
            unpublishable_endpoint_sentence(
                literal, words, "the judge's own bundle", reason=_host_test_reason(kind, literal)
            ),
        )
    return None


def _judge_indicator_unpublished(
    indicator: Indicator, rows: Sequence[Any], report: Any = None
) -> tuple[str, str] | None:
    """Why this judge indicator is not carried, or ``None``: a value it names no row publishes.

    Every value a comparison of a kind the rule answers names — ``=``, each
    member of an ``IN`` list, the operand of ``!=``, ``<`` or ``>`` — is looked
    up in the report's IOC table (``rows``), whose answer is the one rule's for
    that value (the table asks it of every judge value it has no row for,
    ``builder._with_the_judge_s_values``); one value no row publishes declines
    the indicator, with that row's whole answer: every refusing part whole, then
    the facts that fit (``publish_parts.told_whole``). Nothing is asked again here. A
    comparison of a kind the IOC table has no row for (a port, a property of a
    process) is left to the host question and the grounding check before this.
    """
    named = safe_finding_value(getattr(indicator, "name", "") or indicator.pattern)
    answers: dict[tuple[str, str], str] = {}
    for row in rows:
        kind = str(row.kind or "")
        key = (kind, _value_key(kind, row.value))
        if publishes(row.published) or key not in answers:
            answers[key] = row.published or ""
    for value in asserted_values(indicator.pattern or ""):
        answer = answers.get(_row_key(value, answers, report))
        if publishes(answer):
            continue
        said = answer or "no: no row of the report's IOC table names it"
        return (
            UNPUBLISHED_VALUE_CODE,
            f"the judge's indicator {named!r} names {safe_finding_value(value.value)!r}, "
            f"which this run does not publish ({told_whole(said)}). It is not in "
            "the exported bundle and is unchanged in the judge's own bundle.",
        )
    # A comparison of a kind the rule answers for, written as a shape — a
    # ``LIKE`` with its wildcards, a ``MATCHES`` expression, a range — names
    # every value that fits it and none in particular. The rule answers for a
    # value, and ``'%whoami%'`` is not the value ``whoami``: asking it about the
    # text between the wildcards would publish a match nobody put to it, and
    # asking nothing would let a shape carry a value the ``=`` form of the same
    # indicator is refused. It is declined, with the reason, as a refused value is.
    for comparison in read_comparisons(indicator.pattern or ""):
        if not _exported_kind(comparison)[0] or _endpoint_is_readable(comparison.operator):
            continue
        return (
            UNPUBLISHED_VALUE_CODE,
            f"the judge's indicator {named!r} compares {safe_finding_value(comparison.path)} "
            f"{safe_finding_value(comparison.operator.upper())} "
            f"{safe_finding_value(comparison.literal)!r}, which names the values that fit it "
            "rather than one value. The one publish rule answers for a value, so it cannot say "
            "this run may publish what the pattern matches. It is not in the exported bundle "
            "and is unchanged in the judge's own bundle.",
        )
    # No ``=`` and no ``IN``: conditions alone (``!=``, ``<``, ``>``, a negation)
    # name no value the sample has, and no indicator of it.
    if not asserted_values(indicator.pattern or "") and rule_values(indicator.pattern or ""):
        return (UNPUBLISHED_VALUE_CODE, asserts_no_value_sentence(named))
    return None


def _row_key(value: Any, held: Collection[tuple[str, str]], report: Any = None) -> tuple[str, str]:
    """The ``(kind, key)`` among ``held`` that a value a pattern names stands under.

    A registry path may name a key or a value of one, and a pattern that
    writes it whole as the key does not say which: it is what ``report``
    records at that path (:func:`kind_as_recorded`), and where ``held`` has
    no row of that kind, the row of the other kind at the same path.
    """
    kind = str(value.kind)
    if report is not None:
        kind = kind_as_recorded(report, kind, value.value)
    key = _value_key(kind, value.value)
    other = {"registry": "registry_value", "registry_value": "registry"}.get(kind, "")
    if (kind, key) not in held and (other, key) in held:
        return (other, key)
    return (kind, key)


def asserts_no_value_sentence(named: str) -> str:
    """Why a judge indicator of conditions alone is not exported, the reason first."""
    return (
        f"the judge's indicator {named!r} asserts no value: it names no value with = or IN. It is "
        "not in the exported bundle and is unchanged in the judge's own bundle."
    )


class ExtendedSTIXRenderer:
    """Augment a minimal Bundle with the SDOs derived from a ``MalwareReport``.

    ``render(report, base_bundle)`` returns a new ``Bundle`` instance — the
    input bundle is treated as immutable.
    """

    def __init__(self) -> None:
        # Per render: the techniques whose judge relationships went with them,
        # as ``(technique, relationships dropped)``. The report node writes
        # them into ``run_summary.validation`` — an annotation the judge made
        # about a technique the checks rejected is not a defect of the bundle,
        # it is part of what the run has to say about that technique.
        self.unlinked: list[tuple[str, int]] = []
        # Per render: the objects this export declined to carry, as
        # ``(validation code, what and why)``. Nothing is rewritten — the
        # judge's bundle is stored as the run's own record — and the report
        # node writes these rows beside the run's other findings so a reader
        # of the export is told what is not in it.
        self.declined: list[tuple[str, str]] = []
        # Per render: ``{the id an object came with: the id the export derived
        # for it}`` (``_with_stable_ids``), so the judge's label map can name
        # the id each of its objects is published under (``relabelled``).
        self.renamed: dict[str, str] = {}

    def render(
        self,
        report: MalwareReport,
        base_bundle: Bundle | None = None,
        *,
        ledger: Any | None = None,
        corpus: Any = None,
        technique_sources: Any = None,
        ledger_ids: Sequence[str] | None = None,
    ) -> Bundle:
        """Render the extended bundle.

        ``ledger`` is an optional ``TruncationLedger``; the integrity pass at the
        end records what it removed there, which is the measurement the
        repair-versus-reject claim needs. This is the *second* place the pass
        runs — the judge's
        own post-process is the first — so both must report or the aggregate
        undercounts.

        Each published technique's evidence, the set the report's technique
        list carries and every surface prints (``technique_evidence``), is
        written on the sample's ``uses`` edge to that technique as
        ``x_malspark_evidence_refs``, and the sandbox items among its sources
        beside it, named, in ``x_malspark_evidence_note``; an edge to a
        technique whose statements cite no ledger entry and that has no item
        says so in that note. The set
        holds the entries cited by the statements that name the technique,
        read by the matrix builder, each one an id the run issued. The
        attribution's family ids go on a malware object this export mints from
        the family name. An indicator gets the ids the report's IOC table ties
        to its values. Nothing else gets the property.

        ``ledger_ids`` is the run's ledger, in its order. Every id the export
        writes is one it holds, in that order; with no ledger no id is written.
        A family id it does not hold is recorded as
        ``stix.evidence_ref_not_in_ledger`` and left out.
        """
        with one_reading(report):
            return self._render(
                report,
                base_bundle,
                ledger=ledger,
                corpus=corpus,
                technique_sources=technique_sources,
                ledger_ids=ledger_ids,
            )

    def _render(
        self,
        report: MalwareReport,
        base_bundle: Bundle | None = None,
        *,
        ledger: Any | None = None,
        corpus: Any = None,
        technique_sources: Any = None,
        ledger_ids: Sequence[str] | None = None,
    ) -> Bundle:
        objects: list[Any] = []
        self.unlinked = []
        self.declined = []
        self.renamed = {}
        # The instant the report was built, as one UTC stamp: every time the
        # bundle takes from it and the id key read it from here.
        generated_at = _as_utc(report.generated_at)
        ledger_order = {eid: i for i, eid in reversed(list(enumerate(ledger_ids or [])))}
        minted_family_id: str | None = None
        # A verdict of Benign is a finding that this sample is not malware, so
        # the bundle it publishes carries no malware object — neither one the
        # judge wrote as "a container for the object type in STIX" beside an
        # assessment calling the sample benign, nor one minted here. The
        # verdict is the judge's and is published as stated; what is declined
        # is the object that contradicts it, and the decline is recorded.
        benign = str(getattr(report, "verdict", "") or "").strip().lower() == "benign"

        # 1) Preserve everything the judge already emitted, except its
        #    attack-patterns: those are rebuilt from the report's published
        #    technique list below, so the bundle and the report cannot disagree
        #    about what this run found. One audited run exported ten techniques
        #    in the report and zero attack-patterns in the bundle; another
        #    exported three attack-patterns with no ATT&CK reference at all.
        #
        #    What the judge said *about* those techniques stays. Its
        #    relationships carry the confidence, the evidence basis and the
        #    contributing agents it put on each one, and they point at objects
        #    that are about to be replaced — so both ends of every ref move to
        #    the rebuilt object of the same technique before the originals go,
        #    and the annotations travel unedited. A relationship to a technique
        #    the checks rejected has nothing to move to: it is taken out here,
        #    with the technique, and counted as that technique's loss rather
        #    than left to the integrity pass, which would count it a second
        #    time as a dangling ref of the judge's bundle.
        # ``carried`` holds the judge's own indicators, which go through the
        # same cap the minted ones do: the cap used to count only what this
        # renderer made, so a bundle with two judge indicators and fourteen
        # minted ones shipped sixteen against a ceiling of fifteen and the
        # report's own linter said so.
        linked: set[str] = set()
        carried: list[Indicator] = []
        # The judge's malware objects the export declines for a property the
        # standard requires, or named for a family without evidence of the run,
        # and the judge's relationships that name them. The
        # platform's own sample object stands in for such an object, and the
        # relationships move onto it unchanged — confidence, basis and credits
        # as the judge wrote them — so the export's malware object uses what the
        # judge said the sample uses and the judge's number is published.
        stood_in: set[str] = set()
        awaiting_stand_in: list[Any] = []
        withheld = names_the_withheld_family(report, base_bundle.objects if base_bundle else ())
        if base_bundle is not None and not benign:
            stood_in = {
                str(obj.id)
                for obj in base_bundle.objects
                if getattr(obj, "type", "") == "malware"
                and (_missing_what_the_standard_requires(obj) or _is_named(obj, withheld))
            }
        # The report's IOC table as §9 prints it (``builder.ioc_table``: rebuilt
        # by the current rule), read once: every indicator below is a published
        # row of it, and a judge indicator is carried only when each value it
        # names is one. ``corpus`` is not read: no surface decides with more
        # than another.
        del corpus
        from malspark.reporting.builder import ioc_table

        table = ioc_table(report)
        if base_bundle is not None:
            # The judge's objects as this export carries them: copies, so the
            # stamping, the moves and the integrity pass below never edit the
            # bundle the caller handed in, and a second render of it is the same.
            judge_objects = [obj.model_copy(deep=True) for obj in base_bundle.objects]
            self.declined.extend(self._normalize_judge_timestamps(judge_objects, generated_at))
            remap = _technique_remap(report, base_bundle)
            gone = _rejected_pattern_ids(base_bundle, remap)
            # A credit the judge was asked about and kept, naming an agent no
            # source of that name stands behind. The judge's own bundle keeps
            # it; the export's copy of the relationship does not carry it, so
            # no surface prints an agent as having named a technique it never
            # named.
            from malspark.pipeline.validation import unconfirmed_credits

            unconfirmed = {
                credit.index: credit
                for credit in unconfirmed_credits(base_bundle, technique_sources)
            }
            unasked_credits = _unasked_findings(report, "stix.credit_without_claim")
            for position, obj in enumerate(judge_objects):
                kind = getattr(obj, "type", "")
                if position in unconfirmed:
                    credit = unconfirmed[position]
                    obj, row = _without_unconfirmed_credit(
                        obj,
                        credit,
                        asked=not any(
                            said.upper() == str(credit.technique).upper()
                            or _names_the_technique(said, str(credit.technique))
                            for said in unasked_credits
                        ),
                    )
                    self.declined.append(row)
                if kind == "attack-pattern":
                    continue
                if kind == "malware" and benign:
                    named = safe_finding_value(getattr(obj, "name", "") or "it")
                    self.declined.append(
                        (
                            MALWARE_UNDER_BENIGN_CODE,
                            f"the malware object {named!r} is not "
                            "in the exported bundle: this run's verdict is Benign. The object is "
                            "unchanged in the judge's own bundle and the disagreement is in this "
                            "run's validation findings.",
                        )
                    )
                    continue
                if _is_named(obj, withheld):
                    named = safe_finding_value(getattr(obj, "name", "") or "it")
                    self.declined.append(
                        (
                            FAMILY_WITHOUT_EVIDENCE_CODE,
                            f"the malware object {named!r} names a family stated on no "
                            "evidence of this run, so the sample's own object stands in for it "
                            "in the exported bundle. The object is unchanged in the judge's own "
                            "bundle.",
                        )
                    )
                    continue
                incomplete = _missing_what_the_standard_requires(
                    obj, _unasked_findings(report, "stix.is_family_missing")
                )
                if incomplete:
                    self.declined.append(Declined(UNPUBLISHABLE_OBJECT_CODE, incomplete))
                    continue
                carries, left_out = _without_what_names(obj, withheld)
                if left_out:
                    self.declined.append((FAMILY_WITHOUT_EVIDENCE_CODE, left_out))
                if carries is None or _points_at(carries, gone):
                    continue
                moved, technique = _relinked(carries, remap)
                if technique:
                    linked.add(technique)
                if _names_any(moved, stood_in):
                    # The judge's edge from a malware object the export
                    # declined: it moves to the platform's stand-in, unchanged,
                    # once that object exists (below).
                    awaiting_stand_in.append(moved)
                    continue
                if isinstance(moved, Indicator):
                    declined = _judge_indicator_problem(moved) or _judge_indicator_unpublished(
                        moved, table, report
                    )
                    if declined:
                        self.declined.append(declined)
                        continue
                    carried.append(_as_consumers_match_it(moved, report))
                    continue
                objects.append(moved)
            self.unlinked = _unlinked_techniques(base_bundle, gone)

        # 2) Identity SDO for Malspark itself. ``system`` is STIX's word for a
        #    producer that is software; ``software`` is not in the vocabulary.
        #    One id on every export, so a consumer holding several reads one
        #    producer rather than one per run.
        identity = Identity(
            id=PRODUCER_IDENTITY_ID,
            name="Malspark",
            identity_class="system",
            description="Automated multi-agent malware analysis pipeline",
        )
        objects.append(identity)

        # 3) Locate the Malware object (created by judge or here as fallback).
        #    One is minted only where the run says there is malware to name
        #    (``mints_malware_object``); every other bundle is built without
        #    one, and nothing in it refers to one.
        #    A malware object the export declined is stood in for by the sample's
        #    own, whatever other malware object the judge wrote: that one is not
        #    the declined one, and what the judge said of the declined one is
        #    not said of it.
        malware_id = None if benign or stood_in else self._find_malware_id(objects)
        # The family the run exports (the judge's, else the sandbox's), or none
        # for a placeholder: "Unknown" is no family to export an object for.
        # One that cites no evidence of the run is not exported either, and that is recorded.
        family = exported_family(report)
        said = any(row[0] == FAMILY_WITHOUT_EVIDENCE_CODE for row in self.declined)
        if stated_family(report.attribution.family) and not (family or benign or said):
            self.declined.append(
                (
                    FAMILY_WITHOUT_EVIDENCE_CODE,
                    f"the family {safe_finding_value(report.attribution.family)!r} is stated on "
                    "no evidence of this run, so no exported object is named for it.",
                )
            )
        if malware_id is None and mints_malware_object(
            report.verdict, family, stands_in=bool(stood_in)
        ):
            malware_id, minted_family_id = self._mint_malware(
                objects, report, family, ledger_order, withheld
            )
        elif malware_id is not None and family and _malware_named(objects, family) is None:
            # The judge's malware objects stand for this one sample, and the
            # run states a family: the family's own object is added beside
            # them, and the judge's object, unedited, is a variant of it.
            family_obj = Malware(
                name=family,
                description=f"The family this run attributes {report.identity.hashes.sha256} to",
                is_family=True,
                x_malspark_evidence_refs=self._family_refs(report, ledger_order),
            )
            objects.append(family_obj)
            objects.append(
                Relationship(
                    relationship_type="variant-of",
                    source_ref=malware_id,
                    target_ref=family_obj.id,
                )
            )
            minted_family_id = family_obj.id
        if malware_id is not None:
            objects.extend(_onto(edge, stood_in, malware_id) for edge in awaiting_stand_in)

        # 3.5) One attack-pattern per published technique, with a stable id and
        #      an ATT&CK reference, related to the malware object. The judge's
        #      own objects carried whatever id the model minted — including
        #      placeholder UUIDs out of the STIX documentation — and a
        #      technique the report published reached the bundle only if the
        #      judge had happened to emit an object for it. With no malware
        #      object there is nothing for a ``uses`` edge to start at, and the
        #      techniques are published without one.
        for pattern_sdo, uses in _attack_patterns_for(report, malware_id, linked):
            objects.append(pattern_sdo)
            if uses is not None:
                objects.append(uses)

        # 4) to 6.7) One loop over the published rows of the report's IOC table.
        #    Pattern and type are the row's (``ConsolidatedIOC.indicator_type``,
        #    set by the one rule), so the export carries exactly what the table,
        #    ``/iocs`` and MISP publish, and asks the rule nothing of its own.
        #
        #    The sample's own digests are one indicator, every published one a
        #    comparison of it (``sample_identity``): it names the sample, which
        #    is what every consumer of this bundle came for, under the verdict's
        #    word. Its imphash, ssdeep and TLSH (``similarity``) also match
        #    files that are not the sample, so they are an indicator of their
        #    own, carried where the verdict publishes them.
        sample_hash_id: str | None = None
        sha256 = report.identity.hashes.sha256
        own = _published_of_role(table, SAMPLE_IDENTITY_ROLE)
        if sha256 and _SHA256_RE.match(sha256) and own:
            indicator = Indicator(
                name=f"Sample hash {sha256[:12]}",
                pattern=_digests_pattern(own),
                pattern_type="stix",
                indicator_types=[str(own[0].indicator_type)],
            )
            objects.append(indicator)
            sample_hash_id = indicator.id
            if malware_id is not None:
                objects.append(
                    Relationship(
                        relationship_type="indicates",
                        source_ref=indicator.id,
                        target_ref=malware_id,
                    )
                )
            similar = _published_of_role(table, SIMILARITY_ROLE)
            if similar:
                objects.append(
                    Indicator(
                        name=f"Files like the sample {sha256[:12]}",
                        description=similarity_description(similar) or None,
                        pattern=_digests_pattern(similar),
                        pattern_type="stix",
                        indicator_types=[str(similar[0].indicator_type)],
                    )
                )

        #    Every other published row the export has an object for. A network
        #    value and a value the string sweep read come before the judge's own
        #    indicators: a judge indicator naming the same value is the same
        #    indicator written twice, the integrity pass keeps the one queued
        #    first, and the one worth keeping carries the observation. A host
        #    row a sandbox, a persistence record, a static carve, a binding or
        #    the analysis recorded comes after them, once: a value an
        #    indicator above already names is not written twice.
        early, late = _row_indicators(table, report)
        objects.extend(early)
        objects.extend(carried)
        written = {
            (value.kind, _value_key(value.kind, value.value))
            for obj in objects
            if isinstance(obj, Indicator)
            for value in asserted_values(obj.pattern or "")
        }
        for row, made in late:
            key = (str(row.kind or ""), _value_key(str(row.kind or ""), row.value))
            if key in written:
                continue
            written.add(key)
            objects.append(made)
        # A name or a URL somebody watched whose host resolves nowhere outside
        # the analysed network: worth telling a reader about, and recorded; a
        # string sweep's own cut-offs were never going to be published, and
        # recording forty of them a run buries the findings a reader can act on.
        self.declined.extend(_unpublishable_endpoints(report, table))

        # 7) ObservedData for the process tree roots.
        #    The processes and their images are objects of the bundle, named by
        #    ``object_refs``. The sandbox block carries no observation time, so
        #    both ends are the time the report was built — the latest the
        #    observation can have been — and one run is one observation.
        #    A process the sample's lineage rule leaves out of its tree
        #    (explorer.exe under sihost.exe) stays in the snapshot, as the
        #    sandbox watched it, and says so (:func:`_lineage_marks`).
        if report.dynamic is not None and report.dynamic.process_tree:
            roots = distinct_processes(report.dynamic.process_tree)
            observables = _processes_to_observables(
                roots,
                _lineage_marks(
                    roots,
                    str(report.identity.file_name or ""),
                    str(report.identity.hashes.sha256 or ""),
                ),
            )
            if observables:
                objects.extend(observables)
                objects.append(
                    ObservedData(
                        first_observed=generated_at,
                        last_observed=generated_at,
                        number_observed=1,
                        object_refs=[obs.id for obs in observables],
                    )
                )

        # 8) Note wraps the executive summary; abstract is the verdict.
        #
        #    A STIX note is about something, and ``object_refs`` is required
        #    and may not be empty. A bundle with no malware object has none for
        #    it to be about, so it is about the object that stands for the
        #    sample instead — the indicator carrying the sample's own hash,
        #    which is in a band of its own and therefore cannot be capped out
        #    from under the reference. A bundle carrying neither is a bundle
        #    with nothing the note could truthfully be about, and then there is
        #    no note: the summary is in the report, which is where a reader
        #    reads it.
        summary = report.executive_summary.strip()
        about = malware_id or sample_hash_id
        if withheld(summary, prose=True):
            self.declined.append(
                (
                    FAMILY_WITHOUT_EVIDENCE_CODE,
                    "the executive summary names a family stated on no evidence of this run, so "
                    "the export carries no note of it. The report prints it as written.",
                )
            )
        elif summary and about is not None:
            note = Note(
                abstract=(
                    f"{report.verdict_as_published()} — confidence "
                    + (
                        "not assessed"
                        if report.overall_confidence is None
                        else f"{report.overall_confidence:.2f}"
                    )
                ),
                content=summary,
                object_refs=[about],
            )
            objects.append(note)

        # 8.5) Each published technique's evidence, on the sample's ``uses``
        #      edge to it. On the edge and not on the
        #      attack-pattern: the attack-pattern's id is the same in every
        #      export, and one run's evidence written on it would make two
        #      bundles disagree about one object. The edge is this run's claim.
        #      Every object is passed through, so the property on the export
        #      is only ever the record's: a judge object reaches here without
        #      it (``judge_postprocess.PLATFORM_ONLY_PROPERTIES``), and nothing
        #      else is kept.
        objects = _with_record_evidence(
            objects,
            malware_id,
            report,
            ledger_order,
            minted_family_id,
            support=_support_by_pattern(report),
            value_evidence=_value_evidence(table),
        )

        # 9) Report SDO bundles every object_ref. Pre-existing AttackPattern
        #    objects are referenced too so the report stays the single root.
        #    A report with nothing to reference is not emitted: ``object_refs``
        #    is required and a required list may not be empty, and a bundle
        #    holding only this pipeline's identity has nothing to report on.
        refs = [obj.id for obj in objects if obj is not identity]
        if refs:
            objects.append(
                Report(
                    name=f"Malspark analysis of {sha256[:12] if sha256 else 'sample'}",
                    description=(
                        f"Verdict: {report.verdict_as_published()}. "
                        + (
                            f"Severity {report.severity.rating}."
                            if report.severity
                            else "Severity not assessed."
                        )
                    ),
                    published=generated_at,
                    report_types=report_types_for(report.verdict),
                    object_refs=refs,
                )
            )

        # Referential-integrity + dedup pass over the assembled bundle — it
        # collapses indicators duplicated across the judge base bundle and the
        # renderer's synthesized set, and prunes any ref dangling from upstream
        # drops. See judge_postprocess.enforce_bundle_integrity.
        #
        # No count bounds the indicators after it. The export carries every
        # value the one publish rule publishes, which is every ``yes`` row of
        # the report's IOC table: a total cap of fifteen used to drop the
        # lowest-ranked of them, so the table and ``/iocs`` said ``yes`` for
        # values the bundle did not carry.
        from malspark.agents.judge_postprocess import enforce_bundle_integrity

        # An indicator naming the sample by its own digests alone — the judge
        # writes one for its SHA-256 — is the sample's indicator, which now
        # names every digest; it is folded into that one, and what pointed at
        # it points at the sample's.
        if sample_hash_id is not None:
            objects = _folded_into_the_sample(objects, sample_hash_id, report.identity.hashes)
        # Every indicator the export carries says why it is published, in the
        # words the report's IOC table prints for its values.
        objects = _with_the_publish_reason(objects, table)
        # Under which detonations each indicator's values and each technique
        # were observed, where a further detonation observed them.
        objects = _with_the_detonations(objects, table, report)
        objects = enforce_bundle_integrity(objects, ledger=ledger)
        _record_indicator_cap(ledger, removed=0)
        # A note, opinion, grouping or report is about the objects it names,
        # and STIX requires it to name at least one. The passes above take out
        # references to what the export declined; one left naming nothing is
        # an object the standard refuses, and it is declined with the reason
        # rather than exported so.
        objects = self._without_empty_references(objects)
        # Every indicator the export publishes was found for this sample, so
        # each indicates the sample's malware object. Only the sample's own
        # digests used to: an indicator minted from the network block, a
        # string row or the IOC table, and one the judge left unrelated, went
        # out naming nothing it indicates. Three are left as they are: one the
        # judge related to a malware object by any edge (a ``related-to`` is
        # not upgraded), one typed ``benign``, and the similarity digests,
        # which match files that are not the sample. Added once the integrity
        # pass has folded duplicates, so no edge is written for one it removed.
        if malware_id is not None:
            objects = _every_indicator_indicates(
                objects, malware_id, sample_similarity_pattern(report.identity.hashes)
            )
        objects = _produced_by(objects, identity.id, self.declined)
        # Every id derived from the report's identity and what identifies the
        # object, and every time the report's own (``_with_stable_ids``): the
        # same report renders to the same bundle, byte for byte, and another
        # run of the sample to other objects, so no id carries two ``created``.
        sample = str(sha256 or "")
        return Bundle(
            id=_stable_id("bundle", sample, _stamp_key(generated_at)),
            objects=_with_tlp(
                _with_stable_ids(objects, sample, generated_at, self.renamed, own=malware_id),
                report.tlp,
            ),
        )

    def _mint_malware(
        self,
        objects: list[Any],
        report: MalwareReport,
        family: str,
        ledger_order: Mapping[str, int],
        withheld: Naming,
    ) -> tuple[str, str | None]:
        """Add the export's own malware object for the sample to ``objects``.

        Returns its id, and the same id again where the object is named for the
        family, else ``None``.
        """
        from malspark.reporting.category_words import stated_none

        # A category the judge states as none names no malware and no type of it.
        category = None if stated_none(report.malware_category) else report.malware_category
        # One that names a family the export withholds gives the types it names and no more.
        types = with_category_types([category] if category else [], category)
        types = [one for one in types if not withheld(one)]
        category = None if withheld(category) else category
        # The judge's own object named for the family stands for it: the
        # sample's object is then a variant of it, never a second family.
        family_id = _malware_named(objects, family) if family else None
        own_family = family if family_id is None else None
        malware_obj = Malware(
            name=str(own_family or category or "unknown"),
            description=f"Sample {report.identity.hashes.sha256}",
            # Named for the family the run states, it stands for that
            # family; named for a category or ``unknown``, for this sample.
            is_family=bool(own_family),
            malware_types=types,
            # Named from the family, so the family's own citations are
            # this object's; a name from the category or ``unknown`` has
            # none in the record.
            x_malspark_evidence_refs=(
                self._family_refs(report, ledger_order) if own_family else None
            ),
        )
        objects.append(malware_obj)
        if family_id is not None:
            objects.append(
                Relationship(
                    relationship_type="variant-of",
                    source_ref=malware_obj.id,
                    target_ref=family_id,
                )
            )
        return malware_obj.id, malware_obj.id if own_family else None

    def _without_empty_references(self, objects: list[Any]) -> list[Any]:
        """``objects`` less every object whose required references are now empty."""
        while True:
            empty = {
                str(getattr(obj, "id", ""))
                for obj in objects
                if getattr(obj, "type", "") in _ABOUT_OBJECTS
                and not getattr(obj, "object_refs", None)
            }
            if not empty:
                return objects
            kept: list[Any] = []
            for obj in objects:
                if str(getattr(obj, "id", "")) in empty:
                    self.declined.append(
                        Declined(UNPUBLISHABLE_OBJECT_CODE, _names_nothing_sentence(obj))
                    )
                    continue
                refs = getattr(obj, "object_refs", None)
                if isinstance(refs, list) and any(ref in empty for ref in refs):
                    obj = obj.model_copy(
                        update={"object_refs": [ref for ref in refs if ref not in empty]}
                    )
                kept.append(obj)
            objects = kept

    def _family_refs(
        self, report: MalwareReport, ledger_order: Mapping[str, int]
    ) -> list[str] | None:
        """The family's ledger ids the ledger holds; each one it does not is recorded."""
        who = report.attribution.family_source or "judge"
        for raw in report.attribution.family_evidence_ids or []:
            eid = str(raw or "").strip()
            if eid and eid not in ledger_order:
                self.declined.append(
                    Declined(
                        EVIDENCE_REF_NOT_IN_LEDGER_CODE,
                        f"the family {safe_finding_value(report.attribution.family)!r} cites "
                        f"{safe_finding_value(eid)!r}, which this run's ledger does not hold, so "
                        "the export's malware object does not carry it. The attribution keeps "
                        "the citation as written.",
                        by=who,
                    )
                )
        return _evidence_refs(report.attribution.family_evidence_ids, ledger_order)

    @staticmethod
    def _normalize_judge_timestamps(objects: list[Any], stamp: datetime) -> list[Declined]:
        """Stamp the judge's SDOs with the time the platform published them.

        ``created`` and ``modified`` are the platform's bookkeeping — when this
        export made the object — and the prompt tells the judge to leave them
        out; a model that writes them copies the documentation's
        ``2023-01-01T00:00:00Z``. They are set to ``stamp``, the time the
        report was built, matching every renderer-produced SDO.

        Nothing the judge states is touched. ``is_family`` used to be forced to
        ``false`` here, on the reasoning that one sample is not a family; whether
        the object stands for the family is the judge's statement, and it is
        published as written.

        Object ids are left untouched so intra-bundle relationship refs stay
        valid.

        The times the judge writes about the run — ``valid_until``,
        ``first_seen``, ``last_seen``, ``start_time``, ``stop_time`` — are not
        carried: nothing in the run's record dates them, and a time the platform
        cannot ground is not published. An indicator's ``valid_from`` is
        ``stamp`` for the same reason, and one the judge wrote is recorded
        (:func:`_wrote_valid_from`). A kill-chain phase of a chain the
        platform does not know is not carried either. Each is recorded, and the
        judge's own bundle keeps it as written. Returns those records.
        """
        declined: list[Declined] = []
        for position, obj in enumerate(objects):
            if hasattr(obj, "created"):
                obj.created = stamp
            if hasattr(obj, "modified"):
                obj.modified = stamp
            named = safe_finding_value(getattr(obj, "id", "") or getattr(obj, "type", "object"))
            # The object is replaced by a copy without them, so the judge's own
            # model of it is not edited.
            without: dict[str, Any] = {}
            for attribute in _JUDGE_RUN_TIMES:
                if getattr(obj, attribute, None) is not None:
                    without[attribute] = None
                    declined.append(
                        Declined(
                            PROPERTY_NOT_CARRIED_CODE,
                            f"{named!r} carries {attribute}, a time the run's record does not "
                            "ground, so the export does not carry it; the judge's own bundle "
                            "keeps it as written.",
                        )
                    )
            if getattr(obj, "valid_from", None) is not None:
                without["valid_from"] = stamp
                if _wrote_valid_from(obj, stamp):
                    declined.append(
                        Declined(
                            PROPERTY_NOT_CARRIED_CODE,
                            f"{named!r} carries valid_from, a time the run's record does not "
                            "ground, so the export states the time the report was built; the "
                            "judge's own bundle keeps it as written.",
                        )
                    )
            phases = getattr(obj, "kill_chain_phases", None) or []
            unknown = [p for p in phases if p.kill_chain_name not in KNOWN_KILL_CHAINS]
            if unknown:
                without["kill_chain_phases"] = [p for p in phases if p not in unknown]
                names = ", ".join(sorted({safe_finding_value(p.kill_chain_name) for p in unknown}))
                declined.append(
                    Declined(
                        PROPERTY_NOT_CARRIED_CODE,
                        f"{named!r} names a phase of the kill chain {names}, which is not one "
                        "the platform knows, so the export does not carry that phase; the "
                        "judge's own bundle keeps it as written.",
                    )
                )
            if without:
                objects[position] = obj.model_copy(update=without)
        return declined

    @staticmethod
    def _find_malware_id(objects: list[Any]) -> str | None:
        for obj in objects:
            if isinstance(obj, Malware):
                return obj.id
            obj_type = getattr(obj, "type", None)
            if obj_type == "malware":
                return getattr(obj, "id", None)
        return None


def mints_malware_object(verdict: Any, family: str, *, stands_in: bool = False) -> bool:
    """Whether the export writes a malware object of its own for the sample.

    A malware object says the sample is malware, so it is written only where
    the run says so: the verdict is Malware, or the run states a ``family``
    (:func:`stated_family`). ``stands_in`` is true where the judge wrote a
    malware object the export declines for a property the standard requires:
    the export's own then carries what the judge said of it. A Benign verdict
    has none whatever else is stated.
    """
    word = str(verdict or "").strip().lower()
    return word != "benign" and (word == "malware" or bool(family) or stands_in)


def _is_named(obj: Any, withheld: Naming) -> bool:
    """Whether a judge's malware object is named, or aliased, for a family the export withholds."""
    return isinstance(obj, Malware) and any(map(withheld, (obj.name, *obj.aliases)))


# How a property that names other objects of the bundle ends.
_REF_ENDINGS = ("_ref", "_refs")


def _without_what_names(obj: Any, withheld: Naming) -> tuple[Any, str]:
    """A judge's object without its texts that name a family the export withholds, and the
    recorded sentence, ``""`` where it has none.

    What a pattern compares is a value of the run and stays, and an id only names an
    object. ``None`` for an object whose type requires such a text; one that is no domain
    object (a file, a process) states values alone and is kept as it is.
    """
    if not isinstance(obj, STIXObject):
        return obj, ""
    update: dict[str, Any] = {}
    for name in type(obj).model_fields:
        value = getattr(obj, name)
        if name in ("pattern", "type", "id", "relationship_type") or name.endswith(_REF_ENDINGS):
            continue
        if isinstance(value, str) and withheld(value, prose=name != "name"):
            update[name] = None
        elif isinstance(value, list) and any(isinstance(v, str) and withheld(v) for v in value):
            update[name] = [v for v in value if not (isinstance(v, str) and withheld(v))]
    if not update:
        return obj, ""
    whole = any(type(obj).model_fields[name].is_required() for name in update)
    what = "it" if whole else f"its {', '.join(update)}"
    said = (
        f"the {obj.type} {safe_finding_value(obj.id)!r} names a family stated on no evidence of "
        f"this run, so the export does not carry {what}. The object is unchanged in the judge's "
        "own bundle."
    )
    return (None if whole else obj.model_copy(update=update)), said


def _malware_named(objects: list[Any], family: str) -> str | None:
    """The id of the malware object in ``objects`` named for ``family``, whatever its case.

    An object named for the family stands for it as its judge wrote it: one
    with ``is_family: false`` is the judge's answer to the question asked of
    exactly that (``stix.is_family_contradicts_family``), and it stands.
    """
    wanted = family.strip().casefold()
    return next(
        (
            str(obj.id)
            for obj in objects
            if getattr(obj, "type", "") == "malware"
            and str(getattr(obj, "name", "") or "").strip().casefold() == wanted
        ),
        None,
    )


# What an ``indicates`` edge the platform adds says about itself.
PLATFORM_INDICATES_EDGE = (
    "Added by the platform: the indicator was published for this sample, and no edge "
    "the judge wrote relates it to a malware object."
)


def _every_indicator_indicates(
    objects: list[Any], malware_id: str, similarity: str | None = None
) -> list[Any]:
    """``objects`` with an ``indicates`` edge from each indicator unrelated to a malware.

    The edge runs to ``malware_id``, the object that stands for the sample the
    indicators were found for. An indicator the bundle already relates to a
    malware object, by an edge of any type in either direction, keeps what that
    edge says and gets no second one: a judge's ``related-to`` is the judge's
    word that the value does not indicate the malware, and is not upgraded.
    One typed ``benign`` says it indicates no malware and gets none, and the
    sample's similarity digests (``similarity``, the pattern
    :func:`sample_similarity_pattern` writes) match files that are not the
    sample and get none. Each new edge
    says it is the platform's (:data:`PLATFORM_INDICATES_EDGE`), so a reader
    tells it from an edge the judge wrote, and is named by the report object,
    which names every object it reports on.
    """
    present = {str(getattr(obj, "id", "")) for obj in objects}
    if malware_id not in present:
        return objects
    malware = {
        str(getattr(obj, "id", "")) for obj in objects if getattr(obj, "type", "") == "malware"
    }
    linked: set[str] = set()
    for obj in objects:
        if getattr(obj, "type", "") != "relationship":
            continue
        source, target = str(getattr(obj, "source_ref", "")), str(getattr(obj, "target_ref", ""))
        if source in malware:
            linked.add(target)
        if target in malware:
            linked.add(source)
    edges = [
        Relationship(
            relationship_type="indicates",
            source_ref=str(obj.id),
            target_ref=malware_id,
            description=PLATFORM_INDICATES_EDGE,
        )
        for obj in objects
        if getattr(obj, "type", "") == "indicator"
        and str(getattr(obj, "id", "")) not in linked
        and "benign" not in (getattr(obj, "indicator_types", None) or [])
        and (similarity is None or str(getattr(obj, "pattern", "")) != similarity)
    ]
    if not edges:
        return objects
    out: list[Any] = []
    for obj in objects:
        refs = getattr(obj, "object_refs", None)
        if getattr(obj, "type", "") == "report" and isinstance(refs, list):
            obj = obj.model_copy(update={"object_refs": [*refs, *(e.id for e in edges)]})
        out.append(obj)
    return out + edges


def _produced_by(
    objects: list[Any], producer: str, declined: list[tuple[str, str]] | None = None
) -> list[Any]:
    """Every object naming the identity that produced it, as a copy.

    A copy, because the judge's objects are the judge's own bundle's too, and
    that bundle is kept as the run's record (``analysis_reports.judge_stix_bundle``,
    served at ``/reports/{id}/stix?source=judge``). An object that already names a
    producer in this bundle keeps the one it names; one naming an identity the
    bundle does not hold names nothing, the way a relationship pointing at
    nothing does, and is given this one — recorded in ``declined``, because the
    export then says something about the object that its writer did not.
    """
    present = {getattr(obj, "id", None) for obj in objects} - {None}
    out: list[Any] = []
    for obj in objects:
        named = getattr(obj, "created_by_ref", None)
        if getattr(obj, "id", None) == producer or named in present:
            out.append(obj)
            continue
        if "created_by_ref" not in type(obj).model_fields:
            out.append(obj)
            continue
        if named and declined is not None:
            declined.append(
                Declined(UNPUBLISHABLE_PRODUCER_CODE, replaced_producer_sentence(obj, str(named)))
            )
        out.append(produced_by(obj, producer))
    return out


def _as_utc(moment: datetime) -> datetime:
    """``moment`` in UTC, a naive one read as UTC: the form the standard writes with ``Z``."""
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


def _stamp_key(stamp: datetime) -> str:
    """The UTC stamp as the id key carries it, to the microsecond: one instant, one key."""
    return f"{_as_utc(stamp):%Y-%m-%dT%H:%M:%S.%f}Z"


def _stable_id(kind: str, *identifying: str) -> str:
    """The id of a ``kind`` object derived from what identifies it (``STIX_ID_NAMESPACE``).

    The UUIDv5 of the joined values, written in the UUIDv4 form: STIX 2.1
    requires a version 4 UUID of an observable the standard derives no id for
    (a ``process``), and its validator warns on any other version in a domain
    object's id. The bits are the name's digest either way, so the id is the
    same on every render.
    """
    derived = uuid.uuid5(STIX_ID_NAMESPACE, "|".join((kind, *identifying)))
    return f"{kind}--{uuid.UUID(bytes=derived.bytes, version=4)}"


def _identifying(obj: Any, report: tuple[str, str], own: str | None) -> tuple[str, ...] | None:
    """What identifies one exported object besides its kind, or ``None`` to keep its id.

    ``report`` is the report's identity (the sample's SHA-256 and the time the
    report was built), first in every key: an id is one report's, never shared
    by two runs. An indicator is its pattern; the sample's own malware object
    (``own``) the report alone, whatever it is named, and any other malware
    object its name and whether it stands for the family; a relationship its
    type and its two ends (ids already derived); a process its pid, its
    command line and its image. The report, the note and the observed-data are
    the report's one each. The technique objects and the producer's identity
    keep the ids they are derived with already, and a cyber-observable the
    standard derives (a ``file``) or one the judge wrote under any other type
    keeps the id it has.
    """
    kind = str(getattr(obj, "type", "") or "")
    if kind == "indicator":
        return (*report, str(getattr(obj, "pattern", "") or ""))
    if kind == "malware":
        if own is not None and str(getattr(obj, "id", "")) == own:
            return report
        return (*report, str(getattr(obj, "name", "") or ""), str(getattr(obj, "is_family", None)))
    if kind == "relationship":
        return (
            *report,
            str(getattr(obj, "relationship_type", "") or ""),
            str(getattr(obj, "source_ref", "") or ""),
            str(getattr(obj, "target_ref", "") or ""),
        )
    if kind == "process":
        return (
            *report,
            str(getattr(obj, "pid", None)),
            str(getattr(obj, "command_line", None) or ""),
            str(getattr(obj, "image_ref", None) or ""),
        )
    if kind in {"report", "note", "observed-data"}:
        return report
    return None


def _ref_fields(obj: Any) -> list[str]:
    """The properties of ``obj`` that name other objects: every ``*_ref`` and ``*_refs``."""
    names = [*type(obj).model_fields, *(getattr(obj, "model_extra", None) or {})]
    return [n for n in names if n.endswith(("_ref", "_refs"))]


def unresolved_references(objects: Sequence[Any]) -> list[tuple[str, str, str]]:
    """Every reference of a bundle's objects that names no object of the bundle.

    ``(object id, property, reference)`` for each value of a top-level
    ``*_ref`` or ``*_refs`` property the standard defines, of a dumped object
    or a model alike, in order; a custom ``x_`` property names what its writer
    says (``x_malspark_evidence_refs`` names ledger entries) and is not read.
    The OASIS validator reads each object alone and does not ask this.
    """

    def _fields(obj: Any) -> dict[str, Any]:
        if isinstance(obj, Mapping):
            return dict(obj)
        return {name: getattr(obj, name, None) for name in _ref_fields(obj) + ["id"]}

    read = [_fields(obj) for obj in objects]
    held = {str(fields.get("id") or "") for fields in read}
    found: list[tuple[str, str, str]] = []
    for fields in read:
        for name, value in fields.items():
            if not name.endswith(("_ref", "_refs")) or name.startswith("x_"):
                continue
            for ref in value if isinstance(value, list) else [value]:
                if isinstance(ref, str) and ref and ref not in held:
                    found.append((str(fields.get("id") or ""), name, ref))
    return found


def _relinked_refs(obj: Any, remap: Mapping[str, str]) -> Any:
    """A copy of ``obj`` with every reference ``remap`` moves moved, or ``obj`` itself."""
    update: dict[str, Any] = {}
    for name in _ref_fields(obj):
        value = getattr(obj, name, None)
        if isinstance(value, str) and value in remap:
            update[name] = remap[value]
        elif isinstance(value, list) and any(isinstance(v, str) and v in remap for v in value):
            update[name] = [remap.get(v, v) if isinstance(v, str) else v for v in value]
    return obj.model_copy(update=update) if update else obj


# The time every export states for an object all of them share: STIX lets no
# object's ``created`` change, and a consumer holding two reports holds the
# object once. A constant, as the TLP markings' is.
_SHARED_OBJECT_TIME = datetime(2025, 1, 1, tzinfo=UTC)


def _is_shared(obj: Any) -> bool:
    """Whether every report exports this object under one id: a technique, or the producer."""
    return getattr(obj, "type", "") == "attack-pattern" or (
        str(getattr(obj, "id", "")) == PRODUCER_IDENTITY_ID
    )


def _with_stable_ids(
    objects: list[Any],
    sample: str,
    stamp: datetime,
    renamed: dict[str, str] | None = None,
    *,
    own: str | None = None,
) -> list[Any]:
    """``objects`` with ids derived from the report and what identifies them, and its own times.

    Each object :func:`_identifying` names is given the id ``_stable_id``
    derives from the report's identity (``sample`` and ``stamp``) and the
    object's, ``own`` being the id of the sample's own malware object, and
    every reference to its old id follows it. Relationships are
    derived last, from ends already moved. Two objects that the recipe cannot
    tell apart (two notes, two edges of one type between the same ends) are
    told apart by their order in the bundle. ``created``, ``modified`` and an
    indicator's ``valid_from`` are ``stamp``: the time the report was built,
    which the stored report keeps, never the time of the render. A technique
    object and the producer's identity are the same object in every report, so
    their two times are the same in every report (:data:`_SHARED_OBJECT_TIME`).
    A re-rendered report is then the same bundle, and a consumer importing it
    again holds one object per object. ``renamed``, when given, is filled with
    ``{the id an object came with: its derived id}``.
    """
    report = (sample, _stamp_key(stamp))
    used: set[str] = {
        str(getattr(obj, "id", "")) for obj in objects if _identifying(obj, report, own) is None
    }
    remap: dict[str, str] = {}

    def _derive(obj: Any, ends_moved: Any) -> None:
        identifying = _identifying(ends_moved, report, own)
        if identifying is None:
            return
        kind = str(obj.type)
        new_id = _stable_id(kind, *identifying)
        n = 1
        while new_id in used:
            n += 1
            new_id = _stable_id(kind, *identifying, str(n))
        used.add(new_id)
        remap[str(obj.id)] = new_id

    for obj in objects:
        if getattr(obj, "type", "") != "relationship":
            _derive(obj, obj)
    for obj in objects:
        if getattr(obj, "type", "") == "relationship":
            _derive(obj, _relinked_refs(obj, remap))
    # One pass over the objects as they came, so an id is moved once.
    out: list[Any] = []
    for obj in objects:
        old_id = str(getattr(obj, "id", ""))
        obj = _relinked_refs(obj, remap)
        update: dict[str, Any] = {}
        if old_id in remap:
            update["id"] = remap[old_id]
        for name in ("created", "modified"):
            if name in type(obj).model_fields:
                update[name] = _SHARED_OBJECT_TIME if _is_shared(obj) else stamp
        if "valid_from" in type(obj).model_fields:
            update["valid_from"] = stamp
        out.append(obj.model_copy(update=update) if update else obj)
    if renamed is not None:
        renamed.update(remap)
    return out


def relabelled(labels: Mapping[str, Any], renamed: Mapping[str, str]) -> dict[str, Any]:
    """The judge's label map with each id it names moved to the id the export derived for it.

    ``labels`` is ``{the judge's label: the id its object was given}``, or a
    list of ids for a label two objects share (``judge_postprocess``);
    ``renamed`` is the export's ``ExtendedSTIXRenderer.renamed``. An id the
    export did not carry stays as it was.
    """
    return {
        label: [renamed.get(str(i), i) for i in ids]
        if isinstance(ids, list)
        else renamed.get(str(ids), ids)
        for label, ids in labels.items()
    }


def _with_tlp(objects: list[Any], level: str) -> list[Any]:
    """``objects`` marked with the report's TLP level, and its marking definition after them.

    Every domain object and relationship names the level's TLP 2.0 marking
    definition (``tlp_marking``) in ``object_marking_refs``, in place of any
    marking it named; the level is the report's own (``report.tlp``), the one
    its cover prints. A level with no TLP 2.0 definition marks nothing.
    """
    marking = tlp_marking(level)
    if marking is None:
        return objects
    marked = [
        obj.model_copy(update={"object_marking_refs": [marking.id]})
        if isinstance(obj, STIXObject)
        else obj
        for obj in objects
    ]
    return [*marked, marking]


# The namespace the technique objects' ids are derived in: one, in
# ``schemas.stix_models``, for the export and for the judge's own bundle.
_ATTACK_PATTERN_NAMESPACE = ATTACK_PATTERN_NAMESPACE

# This platform's identity, the producer every exported object names. Derived
# in the same namespace, so it is the same object in every export and a
# consumer holding many of them holds one producer. Derived from the product's
# previous name (``malspark.core.previous_name``), so every bundle exported
# before the rename and after it names the same producer.
PRODUCER_IDENTITY_ID = f"identity--{uuid.uuid5(_ATTACK_PATTERN_NAMESPACE, PREVIOUS_NAME)}"


def _pattern_id_for(technique_id: str) -> str:
    """The published object id of one technique. Same id every time."""
    return attack_pattern_id(technique_id)


# The STIX 2.1 ``malware-type-ov`` word for a category word outside that
# vocabulary, where the vocabulary has one. A loader fetches and starts what
# comes next, which the vocabulary calls a downloader (the judges of the stored
# runs wrote ``downloader`` beside the category ``loader``); a stealer takes
# data off the host, which it calls spyware.
_CATEGORY_WORD_TYPES = {
    "loader": "downloader",
    "stealer": "spyware",
    "infostealer": "spyware",
    "rat": "remote-access-trojan",
    "miner": "resource-exploitation",
    "cryptominer": "resource-exploitation",
    "botnet": "bot",
}
_CATEGORY_WORD_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
# The category's head: what it says before a bracket, a semicolon or a comma
# qualifies it ("backdoor (not a downloader)", "worm; no rat observed").
_CATEGORY_HEAD_RE = re.compile(r"[(;,]")
# A word that negates the type word right after it: never a type it names.
_NEGATING_WORDS = frozenset({"no", "not", "non", "never", "without"})


def category_type_words(category: Any) -> list[tuple[str, str]]:
    """Each type word of the category's head with the ``malware-type-ov`` type it names.

    The head is the category before its first bracket, semicolon or comma. A
    hyphenated word that is a vocabulary word whole (``remote-access-trojan``)
    counts as one; any other is read part by part (``info-stealer``,
    ``trojan-downloader``). A vocabulary word counts as itself, a word outside
    the vocabulary as the vocabulary's word for it (:data:`_CATEGORY_WORD_TYPES`);
    a word a negation stands before, and ``unknown``, name no type.
    """
    from malspark.pipeline.validation import MALWARE_TYPES

    head = _CATEGORY_HEAD_RE.split(str(category or "").casefold(), maxsplit=1)[0]
    words: list[str] = []
    for match in _CATEGORY_WORD_RE.finditer(head):
        token = match.group(0)
        words.extend([token] if token in MALWARE_TYPES else token.split("-"))
    named: list[tuple[str, str]] = []
    for index, word in enumerate(words):
        if index and words[index - 1] in _NEGATING_WORDS:
            continue
        kind = word if word in MALWARE_TYPES else _CATEGORY_WORD_TYPES.get(word)
        if kind and kind != "unknown":
            named.append((word, kind))
    return named


def category_malware_types(category: Any) -> list[str]:
    """The ``malware-type-ov`` types a published category names, in the order it names them.

    Read from the category's head (:func:`category_type_words`); each type once.
    """
    return list(dict.fromkeys(kind for _word, kind in category_type_words(category)))


def with_category_types(types: Sequence[str], category: Any) -> list[str]:
    """``types`` as written, then each type the category names that they lack.

    For the export's own malware object: what was written is kept, in its
    order, and nothing is added for a category that names no type or only
    types already there. A judge's object is never given this; the report
    names what it lacks instead (``prose_decisions``).
    """
    held = {str(t).strip().casefold() for t in types}
    return [*types, *(kind for kind in category_malware_types(category) if kind not in held)]


def report_types_for(verdict: str) -> list[str]:
    """The STIX 2.1 ``report_types`` for the verdict the record states.

    A report type says what the report is about (``report-type-ov``; the
    object type ``malware-analysis`` is not one of them). ``malware`` is "a
    characterization of one or more malware instances", which a Malware
    verdict states and a Suspicious or Benign one does not: a Benign export
    once went out typed ``malware``. The vocabulary has no term for a finding
    that the subject is not a threat, and its general entry, ``threat-report``
    ("a broad characterization of a threat across multiple facets"), is the
    one that claims no malware instance.
    """
    return ["malware"] if verdict_word(verdict) == MALWARE_VERDICT else ["threat-report"]


def _published_ids(report: MalwareReport) -> dict[str, str]:
    """``technique id -> published object id`` for the validated mappings."""
    out: dict[str, str] = {}
    for mapping in report.ttp_mappings:
        tid = str(mapping.technique_id or "").strip().upper()
        if tid and tid not in out:
            out[tid] = _pattern_id_for(tid)
    return out


def _declared_technique(obj: Any) -> str:
    """The ATT&CK id an attack-pattern declares, from its reference or its name.

    The reference as written, else an id the name opens with: a name that
    merely begins with a ``T`` ("Token Impersonation") is no id, and an
    attack-pattern the export does not carry is then named by its name.
    """
    return written_technique_id(obj)


def _technique_remap(report: MalwareReport, base_bundle: Bundle) -> dict[str, str]:
    """``judge object id -> published object id``, per surviving technique."""
    published = _published_ids(report)
    remap: dict[str, str] = {}
    for obj in base_bundle.objects:
        if getattr(obj, "type", "") != "attack-pattern":
            continue
        published_id = published.get(_declared_technique(obj))
        if published_id:
            remap[str(getattr(obj, "id", ""))] = published_id
    return remap


def _relinked(obj: Any, remap: dict[str, str]) -> tuple[Any, str]:
    """``obj`` pointing at the rebuilt technique, and the technique it now uses.

    Both ends: a judge relationship is usually ``malware --uses--> technique``,
    and one sourced at the technique would dangle just as surely. A copy rather
    than a write: the judge's bundle is stored as the run's own record and a
    renderer that edited it would change what the run says it answered.

    The second value is the technique of a ``uses`` edge from the sample —
    the one edge the rebuild would otherwise mint a second, unannotated copy
    of. It is ``""`` for every other shape, which keeps the minted edge for a
    technique the judge only related some other way.
    """
    refs = getattr(obj, "object_refs", None)
    if isinstance(refs, list) and any(ref in remap for ref in refs):
        # An object about the judge's techniques is about the rebuilt ones.
        return obj.model_copy(update={"object_refs": [remap.get(r, r) for r in refs]}), ""
    if getattr(obj, "type", "") != "relationship":
        return obj, ""
    source = str(getattr(obj, "source_ref", "") or "")
    target = str(getattr(obj, "target_ref", "") or "")
    update = {
        key: remap[ref]
        for key, ref in (("source_ref", source), ("target_ref", target))
        if ref in remap
    }
    if not update:
        return obj, ""
    moved = obj.model_copy(update=update)
    if str(getattr(obj, "relationship_type", "") or "") != "uses" or target not in remap:
        return moved, ""
    # The technique the edge points at, whatever id it is labelled with.
    return moved, remap[target]


def _rejected_pattern_ids(base_bundle: Bundle, remap: dict[str, str]) -> dict[str, str]:
    """``judge object id -> technique`` for the attack-patterns nothing published."""
    gone: dict[str, str] = {}
    for obj in base_bundle.objects:
        object_id = str(getattr(obj, "id", "") or "")
        if getattr(obj, "type", "") != "attack-pattern" or object_id in remap:
            continue
        gone[object_id] = _declared_technique(obj) or str(getattr(obj, "name", "") or "")
    return gone


def _points_at(obj: Any, gone: dict[str, str]) -> bool:
    """Whether a relationship names an attack-pattern that is not published."""
    if getattr(obj, "type", "") != "relationship":
        return False
    return str(getattr(obj, "source_ref", "") or "") in gone or (
        str(getattr(obj, "target_ref", "") or "") in gone
    )


def _unlinked_techniques(base_bundle: Bundle, gone: dict[str, str]) -> list[tuple[str, int]]:
    """Per technique the checks rejected, how many judge relationships went with it."""
    counts: dict[str, int] = {}
    for obj in base_bundle.objects:
        if getattr(obj, "type", "") != "relationship":
            continue
        for ref in (getattr(obj, "source_ref", ""), getattr(obj, "target_ref", "")):
            label = gone.get(str(ref or ""))
            if label:
                counts[label] = counts.get(label, 0) + 1
                break
    return sorted(counts.items())


def _evidence_refs(ids: Any, ledger_order: Mapping[str, int]) -> list[str] | None:
    """Ledger ids as the export writes them: ids the ledger holds, once each,
    in the ledger's order. ``None`` for none."""
    kept = {str(raw or "").strip() for raw in ids or []}
    held = sorted((eid for eid in kept if eid in ledger_order), key=ledger_order.__getitem__)
    return held or None


def _support_by_pattern(report: Any) -> dict[str, tuple[str, str]]:
    """Per attack-pattern id, ``(support, sentence)`` for a published technique no
    source of which is behaviour (``corroboration.support_sentence``)."""
    out: dict[str, tuple[str, str]] = {}
    for mapping in getattr(report, "ttp_mappings", None) or []:
        support = str(getattr(mapping, "support", "") or "")
        note = support_sentence(
            support,
            getattr(mapping, "source_kinds", None),
            len(getattr(mapping, "sources", None) or []),
            unsettled=support_unsettled(mapping),
            shown=[str(entry) for entry in getattr(mapping, "shown_in", None) or []],
        )
        tid = str(getattr(mapping, "technique_id", "") or "").strip().upper()
        if note and tid:
            out[_pattern_id_for(tid)] = (support, note)
    return out


def _with_record_evidence(
    objects: list[Any],
    malware_id: str | None,
    report: Any,
    ledger_order: Mapping[str, int],
    minted_id: str | None = None,
    support: Mapping[str, tuple[str, str]] | None = None,
    value_evidence: Mapping[tuple[str, str], Sequence[str]] | None = None,
) -> list[Any]:
    """``objects`` with the property on each object exactly as the record gives it.

    The sample's ``uses`` edge to a published technique gets that technique's
    evidence (``technique_evidence``) as the ledger holds it, with a note
    naming the sandbox items among its sources, or, where its statements cite
    no ledger entry and it has no item, the note saying so, and the sources
    its statements cite only to state an absence after them
    (``technique_evidence.evidence_note``). The malware
    object this export minted keeps the family ids it was minted with (already
    checked against the ledger). An indicator gets the ids the
    report's IOC table ties to the values its pattern compares
    (``value_evidence``, :func:`_value_evidence`). Every other object that
    could carry the property carries none. A copy is written rather than the
    object changed, because the judge's objects are the judge's own bundle's too.
    """
    by_pattern: dict[str, list[str]] = {}
    # The note on an edge: the sandbox items beside the set, named apart, or,
    # with neither entry nor item, that no ledger entry is cited; then the
    # sources cited only to state an absence.
    notes: dict[str, str] = {}
    for mapping in getattr(report, "ttp_mappings", None) or []:
        tid = str(getattr(mapping, "technique_id", "") or "").strip().upper()
        if not tid:
            continue
        ids = technique_evidence_ids(mapping)
        if ids is None:
            # Stored before the set was recorded, naming no entry: nothing
            # is said either way.
            continue
        refs = _evidence_refs(ids, ledger_order)
        items = technique_sandbox_items(mapping)
        if refs:
            by_pattern[_pattern_id_for(tid)] = refs
        noted = evidence_note(ids, items)
        if noted:
            notes[_pattern_id_for(tid)] = noted
    out: list[Any] = []
    for obj in objects:
        if EVIDENCE_REFS_PROPERTY not in type(obj).model_fields:
            out.append(obj)
            continue
        current = getattr(obj, EVIDENCE_REFS_PROPERTY, None)
        if minted_id is not None and getattr(obj, "id", None) == minted_id:
            wanted = current
        elif (
            malware_id is not None
            and getattr(obj, "type", "") == "relationship"
            and getattr(obj, "relationship_type", "") == "uses"
            and getattr(obj, "source_ref", None) == malware_id
        ):
            wanted = by_pattern.get(str(getattr(obj, "target_ref", "") or ""))
        elif isinstance(obj, Indicator):
            wanted = _evidence_refs(
                [
                    eid
                    for value in asserted_values(obj.pattern or "")
                    for eid in (value_evidence or {}).get(
                        (value.kind, _value_key(value.kind, value.value)), ()
                    )
                ],
                ledger_order,
            )
        else:
            wanted = None
        if wanted != current:
            obj = obj.model_copy(update={EVIDENCE_REFS_PROPERTY: wanted})
        if EVIDENCE_NOTE_PROPERTY in type(obj).model_fields:
            uses_edge = (
                malware_id is not None
                and getattr(obj, "type", "") == "relationship"
                and getattr(obj, "relationship_type", "") == "uses"
                and getattr(obj, "source_ref", None) == malware_id
            )
            note = notes.get(str(getattr(obj, "target_ref", "") or "")) if uses_edge else None
            if getattr(obj, EVIDENCE_NOTE_PROPERTY, None) != note:
                obj = obj.model_copy(update={EVIDENCE_NOTE_PROPERTY: note})
        if "x_malspark_support" in type(obj).model_fields:
            uses = (
                malware_id is not None
                and getattr(obj, "type", "") == "relationship"
                and getattr(obj, "relationship_type", "") == "uses"
                and getattr(obj, "source_ref", None) == malware_id
            )
            marked = (
                (support or {}).get(str(getattr(obj, "target_ref", "") or "")) if uses else None
            )
            mark = (marked[0], marked[1]) if marked else (None, None)
            if (getattr(obj, "x_malspark_support", None), obj.x_malspark_support_note) != mark:
                obj = obj.model_copy(
                    update={"x_malspark_support": mark[0], "x_malspark_support_note": mark[1]}
                )
        out.append(obj)
    return out


def _attack_patterns_for(
    report: MalwareReport, malware_id: str | None, linked: set[str] | None = None
) -> list[tuple[AttackPattern, Relationship | None]]:
    """One attack-pattern per published technique, and the link it still needs.

    The report's ``ttp_mappings`` is the source, so the bundle names exactly
    the techniques the report names: the same list the ATT&CK section, the
    References and ``/reports/{id}/mitre`` are built from, with the ids the
    catalogue check rejected already out of it. A technique the judge already
    related to the sample gets no second relationship — the judge's own carries
    its confidence and this one would carry none — and neither does one in a
    bundle with no malware object (:func:`mints_malware_object`). The
    relationship this export adds for a technique the judge was asked about and
    did not confirm carries that status as its description, the words its
    ATT&CK row prints (``isr_models.JUDGE_UNCONFIRMED_TECHNIQUE_MARKER``), so
    it is not exported as an unqualified ``uses``; every other edge it adds
    carries none.
    """
    already = linked or set()
    # The matrix adds the marker as a row's last note where the judge gave no
    # answer (``capability_matrix``): read as that last note, whole, under any
    # tactic, so a reason the judge kept a technique with is never the status.
    unconfirmed = {
        str(cell.technique_id or "").strip().upper()
        for cell in getattr(report, "capability_matrix", None) or []
        if not cell.not_published and is_judge_unconfirmed(cell.note)
    }
    out: list[tuple[AttackPattern, Relationship | None]] = []
    seen: set[str] = set()
    for mapping in report.ttp_mappings:
        tid = str(mapping.technique_id or "").strip().upper()
        if not tid or tid in seen:
            continue
        seen.add(tid)
        pattern = AttackPattern(
            id=_pattern_id_for(tid),
            name=mapping.technique_name or tid,
            external_references=[
                {
                    "source_name": "mitre-attack",
                    "external_id": tid,
                    "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                }
            ],
        )
        if malware_id is None or tid in already or pattern.id in already:
            out.append((pattern, None))
            continue
        out.append(
            (
                pattern,
                Relationship(
                    relationship_type="uses",
                    source_ref=malware_id,
                    target_ref=pattern.id,
                    description=(
                        JUDGE_UNCONFIRMED_TECHNIQUE_MARKER if tid in unconfirmed else None
                    ),
                ),
            )
        )
    return out


# ---------------------------------------------------------------------------
# Pattern helpers
# ---------------------------------------------------------------------------


def _escape_stix(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


# The network kinds, and the kinds the string sweep types a row as. The second
# tuple mirrors ``StringIOC.kind``: a kind added there with no answer in
# :func:`indicator_publish_reason` is a kind that falls past the publish rule,
# which is how ten SSH algorithm identifiers left a Benign run as e-mail
# addresses typed ``malicious-activity``.
NETWORK_KINDS: tuple[str, ...] = ("domain", "ip", "url")
STRING_IOC_KINDS: tuple[str, ...] = (
    "url",
    "domain",
    "ip",
    "email",
    "path",
    "registry",
    "mutex",
    "command",
    "secret",
    "crypto_wallet",
    "other",
)
# Every kind the rule may answer with a pattern: the sweep's, and a registry
# value named under its key, which a sandbox's record or the judge names.
_PATTERNED_KINDS = (*STRING_IOC_KINDS, "registry_value")


# A folder written from a drive (``C:\\``) or a share (``\\\\server\\``).
_ROOTED_FOLDER_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\]+\\)")
# The comparison a file's directory is written under.
_PARENT_PATH = ("file", "parent_directory_ref.path")
# Where a user agent is compared: the request header of STIX 2.1's
# ``http-request-ext``, as the pattern reader folds the path (lower case).
_USER_AGENT_PATH = "extensions.'http-request-ext'.request_header.'User-Agent'"
_SEPARATORS = "\\/"


def split_path(value: str) -> tuple[str, str]:
    """``(directory, name)`` of a path, or ``("", value)`` when it names no directory.

    The directory carries no trailing separator, except a root's own
    (``C:\\``, ``/``); a run of separators before the name is one.
    ``%TEMP%\\x.exe`` is ``%TEMP%`` and ``x.exe``.
    """
    cut = max(value.rfind("/"), value.rfind("\\"))
    name = value[cut + 1 :]
    if cut < 0 or not name.strip():
        return "", value
    written = value[: cut + 1]
    directory = written.rstrip(_SEPARATORS)
    if not directory or directory.endswith(":"):
        # A root keeps the one separator that makes it a root.
        return directory + written[len(directory)], name
    return directory, name


def joined_path(directory: str, name: str) -> str:
    """The path of ``name`` in ``directory``, joined by the separator the directory is written with.

    A backslash for a Windows directory (a backslash, a drive, an
    ``%VARIABLE%``), else a forward slash. Two spellings this joins
    differently (``a//b``, ``C:/a\\x``) are one path by ``value_key``.
    """
    if not directory or directory[-1] in _SEPARATORS:
        return directory + name
    return directory + _separator_of(directory) + name


# What a name wholly one path holds nowhere: a quote, a character Windows
# refuses in a name, a control character. A colon stands only after a drive.
_NOT_IN_ONE_PATH_RE = re.compile(r'["*?<>|\x00-\x1f]')
_ONE_PATH_ROOT_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/](?![\\/]))")


def image_path_parts(name: str) -> tuple[str, str] | None:
    """``(directory, base name)`` of a process image name that is wholly one path, else ``None``.

    Wholly one path: rooted at a drive (``C:\\``) or at one separator
    (``/usr``), written with one kind of separator and no run of it, holding no
    quote, no character a Windows name refuses, no control character and no
    colon but the drive's, and a base name with no white space that is not
    ``.`` or ``..``; and the directory joined to the base name
    (:func:`image_path`) is the name again, character for character. A white
    space inside the folder is a folder's (``C:\\Program Files``). Anything
    else is no one path and is left whole: a path followed by arguments
    (``svchost.exe -k GPSvcGroup``) or by a note (``rundll32.exe (cmdline:
    …)``), a quoted path, a name with no folder, an ordinal form, a share, a
    namespace or an ``%VARIABLE%`` spelling.
    """
    if not name or name != name.strip() or not _ONE_PATH_ROOT_RE.match(name):
        return None
    if _NOT_IN_ONE_PATH_RE.search(name) or ":" in name[2:]:
        return None
    if ("\\" in name and "/" in name) or "\\\\" in name or "//" in name:
        return None
    directory, base = split_path(name)
    if not directory or base in {"", ".", ".."} or any(c.isspace() for c in base):
        return None
    return (directory, base) if image_path(directory, base) == name else None


def image_path(directory: str, base: str) -> str:
    """The name :func:`image_path_parts` split: the directory and the base name, joined back.

    By the one kind of separator the directory is written with, which its
    root holds, and none added after a root's own.
    """
    separator = "\\" if "\\" in directory else "/"
    return directory + ("" if directory.endswith(separator) else separator) + base


def _separator_of(directory: str) -> str:
    """A backslash for a directory written the Windows way, else a forward slash."""
    from malspark.reporting.dedupe import is_windows_directory

    return "\\" if is_windows_directory(directory) else "/"


def indicator_pattern(kind: str, value: str, *, value_name: str = "") -> str | None:
    """The STIX pattern for one indicator value, or ``None`` for a kind with none.

    The one place in the tree a pattern is written. A path that wrote its own
    would be a path that had not asked :func:`indicator_publish_reason` first,
    which is how a version number out of a strings table came to be exported as
    malicious infrastructure two sections after the network block had refused
    the same address, and how the e-mail rows were exported with no rule asked
    at all. ``tests/unit/reporting/test_one_network_publish_rule.py`` fails if a
    second place starts writing one.

    "secret" and "crypto_wallet" are deliberately not patterned. STIX 2.1 has
    no SCO for a leaked credential or a wallet address, and inventing a custom
    object would produce a bundle that no consumer can ingest — worse than
    omitting it, because it looks importable and is not. Both kinds are carried
    in the consolidated IOC table instead, where they are typed and readable.
    """
    quoted = _escape_stix(value)
    if kind == "url":
        return f"[url:value = '{quoted}']"
    if kind == "domain":
        # An address is no domain name: a domain object matches none.
        return None if address_as_a_host(value) else f"[domain-name:value = '{quoted}']"
    if kind == "email":
        return f"[email-addr:value = '{quoted}']"
    if kind == "mutex":
        return f"[mutex:name = '{quoted}']"
    if kind == "registry":
        # STIX 2.1 names a key by its hive's full name.
        return f"[windows-registry-key:key = '{_escape_stix(full_hive(value))}']"
    if kind == "registry_value":
        # A value is named under its key (STIX ``windows-registry-key`` and
        # its ``values``): the key and the value's name, one observation. The
        # name begins where the record says, else after the last separator.
        key, name, whole = registry_record(value, value_name)
        if not name or whole != value.strip():
            key, _, name = value.rpartition("\\")
        if not key or not name:
            return None
        return f"[{' AND '.join(_value_comparisons(key, name))}]"
    if kind == "folder":
        # A folder rooted at a drive or a share is a STIX ``directory``; a bare
        # folder name is no path, and has no object.
        if not _ROOTED_FOLDER_RE.match(value):
            return None
        return f"[directory:path = '{quoted}']"
    if kind == "user_agent":
        # The header an HTTP request carries it in (STIX 2.1 ``http-request-ext``).
        return f"[network-traffic:{_USER_AGENT_PATH} = '{quoted}']"
    if kind == "path":
        # A file's name is its last component; the directory it was written
        # in is its parent's path (STIX ``file`` and ``directory``). A
        # consumer matching ``file:name`` on a whole path matches nothing.
        directory, name = split_path(value)
        if not directory:
            return f"[file:name = '{quoted}']"
        return (
            f"[file:name = '{_escape_stix(name)}' AND "
            f"file:parent_directory_ref.path = '{_escape_stix(directory)}']"
        )
    if kind != "ip":
        return None
    try:
        family = "ipv6-addr" if ipaddress.ip_address(value.strip()).version == 6 else "ipv4-addr"
    except ValueError:
        family = "ipv4-addr"
    return f"[{family}:value = '{quoted}']"


# STIX 2.1's ``hashing-algorithm-ov`` name for each digest the IOC table types,
# keyed as the table's type is folded (``SHA-256`` -> ``sha256``). An imphash
# is no hash of the file: it is the PE extension's own property.
_STIX_HASH_NAMES = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "sha512": "SHA-512",
    "ssdeep": "SSDEEP",
    "tlsh": "TLSH",
}
_IMPHASH_PATH = "file:extensions.'windows-pebinary-ext'.imphash"


# The digest a whole hex value of each length is, for a file a tool recorded
# without naming the algorithm. Any other length names no digest.
_DIGEST_BY_LENGTH = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}


def digest_label(value: Any) -> str | None:
    """``MD5``, ``SHA-1``, ``SHA-256`` or ``SHA-512`` by the hex value's length, else ``None``."""
    text = str(value or "").strip()
    if not _WHOLE_DIGEST_RE.match(text):
        return None
    return _DIGEST_BY_LENGTH.get(len(text))


def hash_comparison(algorithm: str, value: str) -> str | None:
    """One comparison naming a file by a digest, or ``None`` for an algorithm STIX has no name for.

    ``algorithm`` as the IOC table types it (``SHA-256``, ``MD5``,
    ``imphash``, ...). The comparison and not the pattern: the sample's own
    digests are one observation of one file (:func:`sample_hash_pattern`).
    """
    key = str(algorithm or "").strip().lower().replace("-", "")
    quoted = _escape_stix(str(value or "").strip())
    if not quoted:
        return None
    if key == "imphash":
        return f"{_IMPHASH_PATH} = '{quoted}'"
    name = _STIX_HASH_NAMES.get(key)
    return f"file:hashes.'{name}' = '{quoted}'" if name else None


def hash_pattern(algorithm: str, value: str) -> str | None:
    """The STIX pattern for a file one digest names, or ``None`` (:func:`hash_comparison`)."""
    comparison = hash_comparison(algorithm, value)
    return f"[{comparison}]" if comparison else None


# The sample's digests in the order the IOC table lists them.
SAMPLE_DIGESTS = (
    ("SHA-256", "sha256"),
    ("SHA-1", "sha1"),
    ("MD5", "md5"),
    ("SHA-512", "sha512"),
    ("imphash", "imphash"),
    ("ssdeep", "ssdeep"),
    ("TLSH", "tlsh"),
)
# The digests that name the sample's own bytes and nothing else, which the
# sample's indicator carries under the verdict's word; and the ones that also
# match other files — an import table's hash, a fuzzy hash — which a separate
# indicator carries under a softer one (:func:`sample_similarity_pattern`).
SAMPLE_IDENTITY_DIGESTS = SAMPLE_DIGESTS[:4]
SAMPLE_SIMILARITY_DIGESTS = SAMPLE_DIGESTS[4:]

# A file digest property, its key quoted or not (``hashes.'SHA-256'``,
# ``hashes.MD5``).
_ANY_HASH_PROPERTY_RE = re.compile(r"^hashes\.('?)([^']+)\1$")


def _sample_digests(hashes: Any, which: Sequence[tuple[str, str]]) -> set[str]:
    found = {str(getattr(hashes, field, "") or "").strip().lower() for _label, field in which}
    found.discard("")
    return found


def _folded_into_the_sample(objects: list[Any], sample_id: str, hashes: Any) -> list[Any]:
    """The objects without the other indicators that name only the sample's own digests.

    Every comparison of such an indicator is a file digest ``=`` to one of the
    sample's identity digests, which the sample's indicator
    (:func:`sample_hash_pattern`) names already. Its labels and external
    references are merged onto a copy of the sample's indicator, and every
    object naming it is copied with the sample's id in its place: nothing the
    caller handed in is changed, so the judge's bundle renders the same twice.
    The integrity pass then drops the edge that became a duplicate.
    """
    from malspark.agents.judge_postprocess import _merge_indicator_sets

    own = _sample_digests(hashes, SAMPLE_IDENTITY_DIGESTS)
    folded: dict[str, str] = {}
    merged: list[Any] = []
    kept: list[Any] = []
    for obj in objects:
        if isinstance(obj, Indicator) and obj.id != sample_id:
            comparisons = read_comparisons(obj.pattern or "")
            if comparisons and all(
                c.readable
                and c.operator == "="
                and c.object_type == "file"
                and _ANY_HASH_PROPERTY_RE.match(c.prop)
                and c.literal.strip().lower() in own
                for c in comparisons
            ):
                folded[obj.id] = sample_id
                merged.append(obj)
                continue
        kept.append(obj)
    if not folded:
        return kept
    out: list[Any] = []
    for obj in kept:
        if isinstance(obj, Indicator) and obj.id == sample_id:
            sample = obj.model_copy(deep=True)
            for other in merged:
                _merge_indicator_sets(sample, other)
            out.append(sample)
            continue
        update: dict[str, Any] = {
            key: folded[str(getattr(obj, key, ""))]
            for key in ("source_ref", "target_ref")
            if str(getattr(obj, key, "") or "") in folded
        }
        refs = getattr(obj, "object_refs", None)
        if isinstance(refs, list) and any(str(ref) in folded for ref in refs):
            update["object_refs"] = list(dict.fromkeys(folded.get(str(r), r) for r in refs))
        out.append(obj.model_copy(update=update) if update else obj)
    return out


def sample_hash_pattern(hashes: Any) -> str:
    """The sample as one file named by every identity digest it holds, joined by ``OR``.

    One observation expression, so a consumer matching any of the digests
    matches the sample; the SHA-256 leads, as every identity carries one.
    """
    comparisons = [
        comparison
        for label, field in SAMPLE_IDENTITY_DIGESTS
        if (comparison := hash_comparison(label, str(getattr(hashes, field, "") or "")))
    ]
    return f"[{' OR '.join(comparisons)}]"


def sample_similarity_pattern(hashes: Any) -> str | None:
    """The sample's imphash, ssdeep and TLSH joined by ``OR``, or ``None`` when it holds none.

    Each also matches files that are not the sample — another build sharing
    its import table, a near copy — so they are no identity of it.
    """
    comparisons = [
        comparison
        for label, field in SAMPLE_SIMILARITY_DIGESTS
        if (comparison := hash_comparison(label, str(getattr(hashes, field, "") or "")))
    ]
    return f"[{' OR '.join(comparisons)}]" if comparisons else None


# A mailbox: a local part, one ``@``, and a domain part. Deliberately the
# syntax and nothing more — whether anything could answer for the domain is the
# host rule's question, asked separately below, and whether anybody but the
# sample's own bytes knows the address is the corroboration question's.
_EMAIL_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}@([A-Za-z0-9.\-]{1,255})$")


def email_is_publishable(value: Any) -> bool:
    """Whether this literal is an address at all, and one that could exist.

    A string sweep reads any run of bytes with an ``@`` in it as a mailbox.
    The syntax question catches what has no address's form (a local part that
    starts or ends with a dot, a domain part holding a character no host
    name holds); the domain part goes through the same host rule a domain
    indicator does, so a mailbox at a name nothing outside the analysed
    network could answer for is refused the way that name would be. A text of
    an address's form passes both whatever it is: ``aes128-gcm@openssh.com``,
    an SSH algorithm identifier, and ``z@D.setdefault``, a fragment of Python
    source, are each answered ``True``. Whether anything in the run reads such
    a text as a mailbox is asked of the IOC table's row
    (``reporting.string_row_form``).
    """
    return email_failure(value) == ""


# A row's answer where the host test refused its value: the reason the test
# gives (:func:`host_failure`, :func:`url_failure`, :func:`email_failure`),
# under the family's one subject. No renderer words a host reason of its own.
HOST_TEST_FOUND = "the publish rule found that {reason}"


def is_a_mailbox(value: Any) -> bool:
    """Whether a value is written as one mailbox, whatever its host is."""
    text = str(value or "").strip()
    local = text.rsplit("@", 1)[0]
    return (
        _EMAIL_RE.match(text) is not None
        and not local.startswith(".")
        and not local.endswith(".")
        and ".." not in local
    )


def bare_mailbox(value: Any) -> str:
    """The mailbox a text writes, its angle brackets or its ``mailto:`` off, or ``""``."""
    text = str(value or "").strip()
    if text.startswith("<") and text.endswith(">"):
        text = text[1:-1].strip()
    if text[:7].lower() == "mailto:":
        text = text[7:].partition("?")[0]
    return text if is_a_mailbox(text) else ""


def email_failure(value: Any) -> str:
    """Why this literal is no mailbox that could exist, ``""`` when it is one.

    The syntax is asked first, and only a mailbox it passes is asked the host
    test of its domain part (:func:`host_failure`).
    """
    if not is_a_mailbox(value):
        return "it is not a mailbox by its syntax"
    reason = host_failure(str(value).strip().rpartition("@")[2])
    return f"its domain part fails the host test: {reason}" if reason else ""


# A label of a name as a program writes one. Host names are written in lower
# case wherever they are written — DNS does not distinguish case and nothing
# capitalises one — and the last label of a name that could exist is letters or
# a punycode label.
_LOWER_LABEL_RE = re.compile(r"^[a-z0-9-]+$")
_LAST_LABEL_RE = re.compile(r"^(?:[a-z]{2,}|xn--[a-z0-9-]+)$")


def reads_as_a_host_in_the_bytes(domain: Any) -> bool:
    """Whether a name lifted out of a file reads as a host rather than as code.

    Asked only of a value the string sweep produced, where the capitalisation
    is the program's own and therefore says something. ``D.setdefault`` and
    ``r.Regsvr`` are attribute accesses in embedded source; ``openssh.com`` and
    ``crl.sectigo.com`` are names. The host rule cannot tell them apart — its
    last-label test is deliberately a shape rather than a list of TLDs, and
    ``setdefault`` is shaped exactly like one — and this can: an identifier
    capitalises the thing it is reaching into, and a host name never does.

    Not asked of a name anybody observed, and not asked of the judge's own
    objects: a model writing ``Example.COM`` has written a host, and refusing
    it would be this rule answering a question about capitalisation that only
    means something in a byte image.
    """
    labels = str(domain or "").strip().split(".")
    if len(labels) < 2 or not all(_LOWER_LABEL_RE.fullmatch(label) for label in labels):
        return False
    return _LAST_LABEL_RE.fullmatch(labels[-1]) is not None


def _mailbox_host_stands(value: Any, corroborated_by: str) -> bool:
    """Whether a mailbox read out of the file's bytes names a host after its ``@``.

    A second source that holds the mailbox answers what its capitals leave
    open: a note writes ``DECRYPT@EXAMPLE.COM`` as readily. A part whose last
    label is no name the DNS root holds, and a member access
    (:func:`_spelled_as_code`), stay code whatever holds them.
    """
    domain = str(value or "").strip().rsplit("@", 1)[-1]
    if reads_as_a_host_in_the_bytes(domain):
        return True
    if not corroborated_by or _spelled_as_code(domain):
        return False
    last = domain.lower().rpartition(".")[2]
    return reads_as_a_host_in_the_bytes(domain.lower()) and (last == "onion" or last in _KNOWN_TLDS)


def path_names_a_file(value: Any) -> bool:
    """Whether this literal names a file rather than a directory or a root.

    ``/Users/``, ``C:\\`` and a bare drive letter name a place, not a file, and
    a consumer matching on ``file:name`` can do nothing with one. A trailing
    separator is the tell every one of them carries.
    """
    text = str(value or "").strip()
    if not text or text.endswith(("/", "\\")):
        return False
    last = re.split(r"[\\/]", text)[-1]
    return bool(last) and re.fullmatch(r"[A-Za-z]:", last) is None


def _from_the_strings(source: Any) -> bool:
    """Whether a row's source is the string sweep's (or none recorded, read as the sweep's)."""
    return str(source or "").strip().lower() in ("", "strings")


# Why a path read out of the file's text is not the shape of a file the sample
# uses, in the order the rule asks it.
COMPILE_ARTIFACT_PATH = "a path of the toolchain that built the file, not one the sample uses"
CLASS_REFERENCE_PATH = "a class reference of a bundled runtime, not a file path"
NOT_A_FILE_SHAPE = (
    "neither a listed file extension nor a system location, so not the shape of a file the "
    "sample uses"
)


def catalogue_path_reason(value: str) -> str:
    """Why the catalogue calls a path every Windows host's, or ``""``: the analysis route's test.

    The value asked as the analysis asks a file path it states
    (``stated_host_values.benign_reason``), whose catalogue tests hold a
    folder's: a path made only of drives, names Windows gives its own folders
    and a profile name, a word of a task definition, and a file Windows ships
    in the folder it keeps it in. The sample's own copy is not asked here: a
    row of the file's text carries no sandbox's name for the sample.
    """
    from malspark.reporting.stated_host_values import benign_reason, typed_kind

    kind = typed_kind("file path")
    return benign_reason(kind, str(value or "").strip()) if kind is not None else ""


# The catalogue's word for a registry row's kind: a key, and a value named under its key.
_REGISTRY_WORDS = {"registry": "registry key", "registry_value": "registry value"}


def catalogue_registry_reason(kind: str, value: Any) -> str:
    """Why the catalogue calls a registry key or value every Windows host's, or ``""``.

    The analysis route's own test (``stated_host_values.benign_reason``), asked
    whoever recorded the row and whoever names it: an indicator on such a key
    matches every Windows host. What the sample wrote under it is a value of
    its own, named with its key (:func:`registry_value_path`).
    """
    from malspark.reporting.stated_host_values import benign_reason, typed_kind

    typed = typed_kind(_REGISTRY_WORDS.get(kind, ""))
    return benign_reason(typed, str(value or "").strip()) if typed is not None else ""


# Beside the refusal of a value every host has: what of it can be the sample's.
DATA_ALONE_IS_THE_SAMPLE_S = (
    "every host has its key and its name, and only the data written there can be the sample's"
)


def registry_value_path(key: Any, name: Any) -> str:
    """A registry value as it is named: the whole path of it (``dedupe.registry_record``)."""
    return registry_record(key, name)[2]


def _catalogue_reason(kind: str, value: str, *, from_strings: bool, shape_asked: bool) -> str:
    """The catalogue's refusal of one row, or ``""``: a registry row's, and a path's of the text.

    ``shape_asked`` is whether the path's shape already refuses it, which is
    then its reason.
    """
    if kind in REGISTRY_KINDS:
        return catalogue_registry_reason(kind, value)
    if kind == "path" and from_strings and not shape_asked:
        return catalogue_path_reason(value)
    return ""


def _string_path_shape(value: str) -> str:
    """Why a path the string sweep read is not the shape of a file the sample uses, or ``""``.

    A build's own path, a bundled runtime's class reference, and a value with
    no listed extension that names no system location (``IOC_FILE_EXTENSIONS``,
    :func:`_looks_like_real_path`).
    """
    text = str(value or "").strip()
    if COMPILE_ARTIFACT_RE.search(text):
        return COMPILE_ARTIFACT_PATH
    if FOREIGN_CLASS_REF_RE.match(text):
        return CLASS_REFERENCE_PATH
    if not _looks_like_real_path(text):
        return NOT_A_FILE_SHAPE
    return ""


# What a row of the IOC table is (``ConsolidatedIOC.role``): the sample's own
# digests, its similarity digests, a value an export carries, a value listed.
SAMPLE_IDENTITY_ROLE = "sample_identity"
SIMILARITY_ROLE = "similarity"
INDICATOR_ROLE = "indicator"
LISTED_ROLE = "listed"
_DIGEST_ROLES = frozenset({SAMPLE_IDENTITY_ROLE, SIMILARITY_ROLE})


def stated_verdict(report: Any) -> Any:
    """The verdict the rule is asked under: the judge's, stated with a confidence, else unstated."""
    stated = _field(report, "overall_confidence") is not None
    return _field(report, "verdict") if stated else UNSTATED_VERDICT


def withheld_by_the_verdict(verdict: Any, digest: str = "") -> str:
    """Why ``verdict`` withholds a value as an indicator, or ``""`` when it does not.

    Read off the one declared table (``schemas.judgement.PUBLICATION_BY_VERDICT``),
    whoever recorded the value: the sample's own digests (``digest``
    ``sample_identity``) are published under every verdict, its similarity
    digests (``similarity``) and every other value as the table says.
    """
    publication = publication_for(verdict)
    if digest == SAMPLE_IDENTITY_ROLE:
        return ""
    if digest == SIMILARITY_ROLE:
        return "" if publication.similarity_digests else publication.similarity_withheld
    return publication.others_withheld


def indicator_publish_reason(
    kind: str,
    value: str,
    source: Any,
    reputation: Any = None,
    *,
    corroborated_by: str = "",
    recovered: str = "",
    verdict: Any = None,
    also_plain: str = "",
    unattributed: str = "",
    kept_by: str = "",
    mentioned_by: str = "",
    in_published_url: str = "",
    listed_by: str = "",
    seen_in: str = "",
    tool_search: str = "",
    asked_in: str = "",
    untold: str = "",
    kept_address: str = "",
    url_only: str = "",
    bound: str = "",
    stated: Any = None,
    spelled: str = "",
    digest: str = "",
    judge_s_value: bool = False,
    judge_names_none: bool = False,
) -> str | None:
    """Why this run may publish one indicator of ``kind``, or ``None``.

    The verdict's table first (:func:`withheld_by_the_verdict`): a value it
    withholds is not published, whoever recorded it. ``digest`` names one of
    the sample's own digests (``sample_identity`` or ``similarity``), which
    the table answers by its class. Every other question is the evidence's
    (:func:`_evidence_reason`).
    """
    if withheld_by_the_verdict(verdict, digest):
        return None
    if digest:
        # The sample's own digest, which the router established: its identity.
        return "identity"
    return _evidence_reason(
        kind,
        value,
        source,
        reputation,
        corroborated_by=corroborated_by,
        recovered=recovered,
        verdict=verdict,
        unattributed=unattributed,
        kept_by=kept_by,
        in_published_url=in_published_url,
        kept_address=kept_address,
        url_only=url_only,
        bound=bound,
        stated=stated,
        spelled=spelled,
        judge_s_value=judge_s_value,
    )


def _evidence_reason(
    kind: str,
    value: str,
    source: Any,
    reputation: Any = None,
    *,
    corroborated_by: str = "",
    recovered: str = "",
    verdict: Any = None,
    unattributed: str = "",
    kept_by: str = "",
    in_published_url: str = "",
    kept_address: str = "",
    url_only: str = "",
    bound: str = "",
    stated: Any = None,
    spelled: str = "",
    judge_s_value: bool = False,
    extracted: str = "",
    extracted_alone: bool = False,
    extracted_role: str = "",
) -> str | None:
    """Why the evidence lets this run publish one indicator of ``kind``, or ``None``.

    ``judge_s_value`` is set when the value asked is one the judge's indicator
    names and no tool's row holds (``judge_value_answer``): it is asked as the
    string sweep's for its sources, and is not the sweep's, so the questions
    about the shape of a value the sweep read are not asked of it.

    ``stated`` is a host value the analysis states (source ``analysis``: a row
    of the report model's identifier table, read by
    ``stated_host_values.read_stated``). It stands on the analysis's typing
    and on code's checks of it, value by value — a typed kind the export has
    an object for, created or written, found in an entry the row cites (whole,
    or inside a longer run of text, which its answer then says),
    no template, not every host's, a verdict that publishes
    (``stated_host_values.stated_refusal``) — and on nothing else.

    ``bound`` is the chain that binds a decoded text to the API argument the
    code passes it to whole (``reporting.call_bindings``): such a value stands
    on that chain, which is its reason, wherever the export has an object for
    its kind (a path that names a file).

    ``extracted`` is set on an address the sandbox extracted by itself (source
    ``extracted``, ``reporting.extracted_record``): it says which item and
    entry state it, and such a value stands on that statement under the tests
    of :func:`_extraction_refusal`. ``extracted_alone`` says a field holds the
    address and nothing else, not a text that only mentions it, and
    ``extracted_role`` what the field says it is where that is something else.

    ``untold`` is set on a sandbox row the judge's indicator names when the
    judge was never asked with the sandbox's fact (:func:`sandbox_row_kwargs`):
    its keep is then not among ``kept_by``, and publishes nothing.

    A file, digest, key or mutex the sandbox recorded (source ``sandbox``) is
    published only as an indicator the judge names (:data:`HOST_ROW_NOT_NAMED`):
    one a process of the sample's tree made on the judge's keep (``kept_by``),
    one no record attributes on its keep against that fact (``unattributed``).

    ``in_published_url`` names a URL this run publishes whose host is this
    domain (:func:`published_url_hosts`). The domain follows that URL's
    decision: one live run published two C2 URLs and neither of their names,
    because the judge wrote URL indicators only and nothing carried a
    published URL's host to a row of its own. A well-known benign host does
    not follow its URL: it is published only when a model kept the host itself.

    ``unattributed`` is why a sandbox row is not the sample's own observation
    — a flow the report does not attribute to the sample's process tree, a
    well-known benign name the guest resolved, a TLS name only the capture
    recorded — and ``kept_by`` the judge's indicator that names the value
    (:func:`sandbox_row_kwargs`). Such a row is published when the judge kept
    it, or when a recovering tool also read the value and the recovery admits
    it (``_recovered_and_held``); the observation alone is the guest's
    traffic. An analyst's artifact listing the value (``listed_by``)
    and a claim that only mentions it (``mentioned_by``) keep nothing: a
    model's list never overrides what the sandbox says about a value.

    A public DNS resolver is never published, whoever lists or names it.

    A value's standing comes from where the platform saw it: the sandbox rule
    above for a value the sandbox view holds, the source below for a value a
    tool read out of the file or a recovering tool decoded. A value only an
    analyst listed (``source`` ``analyst``) is asked the questions a string
    sweep's value is asked, which a listing answers none of, and is otherwise
    published only when the judge named it, as it was before this rule.

    One rule for every kind the platform mints, and every minting path asks it:
    the network block's own rows, the string rows that reach the bundle through
    ``static.interesting_strings``, and the judge's own indicator objects. It
    used to answer for the three network kinds only, and everything else — an
    e-mail address, a file name, a registry key, a mutex — fell past it into
    the cap's file-name band and was exported with no question asked.

    Two halves, in this order. Could this value be the thing it claims to be:
    a host that could exist, a mailbox, a path naming a file. And does anything
    but the sample's own byte image know it: a sandbox observation, an analyst
    claim citing evidence that holds it, a reputation record. ``source`` is who
    recorded the row, and ``corroborated_by`` is what a caller found for a row
    whose source is by construction the string sweep.

    A network value the sample hid and only a recovering tool read — one the
    run's record (:func:`emulation_from_ledger`) holds from a FLOSS decoded,
    stack or tight string or a ``decode_string_blobs`` result, that the static
    string sweep did not also read as a plain string (``also_plain`` names the
    sweep's entry when it did, and the value is then the sweep's) — is a
    source of its own (``recovered``: "recovered by emulation (decoded
    strings), ev_NNNN" or "decoded from the file's own bytes
    (decode_string_blobs), ev_NNNN"). Each such value is a row of the string
    sweep's source in the network block (the builder adds it through
    ``recovered_network_values``), and this is the question that decides it.
    Hiding a host behind encoding is a deliberate act benign software rarely performs,
    where a plain string in a binary is routinely benign. It admits a domain,
    an address or a URL that passes every other question here — the host
    question, the address classes, the reputation half — and is not a
    well-known benign host or a denied URL host. It admits nothing under a
    Benign ``verdict``, nor under one the judge did not state with a confidence:
    a Benign run publishes no malicious indicator, and the refusal says so.
    Nor a name its recovering tool spelled in the shape of a code identifier
    (``spelled``, the tool's spelling of the name, :func:`_spelled_as_code`):
    a runtime's ``time.Date`` is no hidden host.
    A value only the string sweep read stays unpublished.
    """
    if kind == "ip" and is_public_resolver(value):
        return None
    if stated is not None:
        from malspark.reporting.stated_host_values import stated_reason, stated_refusal

        return None if stated_refusal(stated, verdict) else stated_reason(stated)
    if extracted:
        refusal = _extraction_refusal(kind, value, extracted_alone, extracted_role, verdict)
        return None if refusal else extracted
    if kind in REGISTRY_KINDS and catalogue_registry_reason(kind, value):
        # Every Windows host's, whoever recorded it and whoever names it.
        return None
    if bound:
        # Never under a Benign verdict, nor one the judge stated no confidence
        # for, as a value only a recovering tool read (``_emulation_admits``).
        if _is_benign_verdict(verdict) or verdict == UNSTATED_VERDICT:
            return None
        if kind == "user_agent" and reads_as_a_browser_user_agent(value):
            # A pattern on it would match the browsers' own traffic.
            return None
        if indicator_pattern(kind, value) is None:
            return None
        if kind == "path" and not path_names_a_file(value):
            return None
        token = distinctive_user_agent_token(value) if kind == "user_agent" else ""
        # A browser-shaped one is published for the token the browsers do not send.
        return f"{bound}; {carries_its_own_token(token)}" if token else bound
    if unattributed and kind in ASKED_HOST_KINDS:
        # A host row no process of the sample's tree made is not its
        # observation: it is published only on the judge's keep against that fact.
        return _kept_with_the_fact(kept_by, unattributed)
    if unattributed and kind in CAPTURE_KINDS:
        # A capture's value no process is named beside: never the sample's own.
        return None
    if kind in HOST_KINDS and _recorded_by_the_sandbox(source):
        # One a process of the sample's tree made: published only on the
        # judge's indicator, never on the record alone (HOST_ROW_NOT_NAMED).
        if not kept_by or not _host_value_could_publish(kind, value):
            return None
        return f"{_kept_by_a_model(kept_by)}; {HOST_ROW_OF_THE_TREE}"
    if listed_only_by_an_analyst(kind, source):
        if kind not in ("domain", "ip", "url"):
            # A mutex, a path, a registry key only an analyst listed: a
            # listing is no source, and the judge's own value is its own row.
            return None
        if kept_by and _could_be_infrastructure(kind, value, source):
            return _kept_by_a_model(kept_by)
        source = "strings"
    if kind == "domain":
        if domain_failure(value):
            return None
        if in_published_url and host_rides_a_url(value):
            return f"the host of {in_published_url}, which this run publishes"
        if in_published_url and is_shared_hosting_tenant(value) and not unattributed:
            # A tenant's name on shared hosting stands on evidence of its own:
            # a keep, the sample's own observation, a recovery; never the URL.
            return (
                _kept_with_the_fact(kept_by, unattributed, kept_address)
                or (None if url_only else corroboration_reason(source, reputation, value))
                or _emulation_admits(value, recovered, verdict, spelled)
            )
        if in_published_url or unattributed:
            return _kept_with_the_fact(kept_by, unattributed, kept_address) or _recovered_and_held(
                value, recovered, verdict, unattributed
            )
        return corroboration_reason(source, reputation, value) or _emulation_admits(
            value, recovered, verdict, spelled
        )
    if kind == "ip":
        if unattributed and address_is_publishable(value, source):
            return _kept_with_the_fact(kept_by, unattributed, kept_address) or _recovered_and_held(
                value, recovered, verdict, unattributed
            )
        admitted = ip_corroboration_reason(value, source, reputation)
        if admitted or not address_is_publishable(value, source):
            return admitted
        return _emulation_admits(value, recovered, verdict)
    if kind == "url":
        host = url_host(value)
        # A URL on an address answers as the address does: never on a public
        # resolver, and on an address the sandbox did not attribute to the
        # sample's tree only when the judge kept it.
        if is_public_resolver(host.strip("[]")) or _on_an_unpublished_address(value, source):
            return None
        if unattributed and host_is_public(host):
            return _kept_with_the_fact(kept_by, unattributed, kept_address) or _recovered_and_held(
                host, recovered, verdict, unattributed
            )
        admitted = url_corroboration_reason(value, source, reputation)
        if admitted or not host_is_public(host):
            return admitted
        if on_a_denied_url_host(value):
            return None
        return _emulation_admits(host, recovered, verdict, spelled)
    if kind == "email":
        if not email_is_publishable(value):
            return None
        # A mailbox the string sweep read out of the file answers one question
        # more than one the judge asserted: whether its domain part reads as a
        # host at all. The capitalisation in a byte image is the program's own,
        # and an attribute access capitalises what it reaches into.
        if str(source or "").strip().lower() in ("", "strings") and not _mailbox_host_stands(
            value, corroborated_by
        ):
            return None
    if kind == "path" and not path_names_a_file(value):
        return None
    if (
        kind == "path"
        and _from_the_strings(source)
        and not judge_s_value
        and _string_path_shape(value)
    ):
        # A path read out of the file's text is asked its shape before who
        # else saw it: the answer is about the value, not about its sources.
        return None
    if kind == "path" and _from_the_strings(source) and catalogue_path_reason(value):
        # Then the catalogue the analysis route asks of the same value, before
        # a second source publishes it: one value, one answer on both routes.
        return None
    if kind == "hash":
        # A digest is publishable when it is whole and somebody other than the
        # string sweep knows it: the sample's own identity, a sandbox's dropped
        # file, an analyst's carved payload, a second source's record. A run of
        # hex the byte image carries is not a file anybody has.
        if not _is_a_whole_digest(value):
            return None
        if str(source or "").strip().lower() not in ("", "strings"):
            return str(source)
        return corroborated_by or None
    # A command line is not an indicator this platform publishes: it is a
    # behaviour a detection rule reads, not a value a blocklist or the /iocs
    # feed matches on, and STIX has no pattern this export writes for one. The
    # rule answers it — no — rather than leaving it to whichever path asks.
    if kind not in _PATTERNED_KINDS or indicator_pattern(kind, value) is None:
        return None
    if str(source or "").strip().lower() not in ("", "strings"):
        return str(source)
    return corroborated_by or None


def _extraction_refusal(kind: str, value: str, alone: bool, role: str, verdict: Any) -> str:
    """Why an address the sandbox extracted is not published, or ``""`` when it is.

    The questions a value a recovering tool read is asked: the host test, the
    address classes, a background host, a verdict that publishes. One a text
    only mentions is anybody's (a note names where to buy coins), save a
    hidden service, which its own checksum makes an address. One no name it
    stands under says is the sample's own (``role``: a file, a victim's site, a
    rule's link, an unknown field) stays unpublished.
    """
    host = url_host(value) if kind == "url" else value
    if kind == "domain" and domain_failure(value):
        return HOST_TEST_FOUND.format(reason=f"it fails the host test: {domain_failure(value)}")
    if kind == "url" and url_failure(value):
        return HOST_TEST_FOUND.format(reason=url_failure(value))
    if kind == "ip" and not address_is_publishable(value, "strings"):
        return f"it is {NO_INDICATOR_ADDRESS}"
    if kind == "url" and _on_an_unpublished_address(value, "strings"):
        return f"its host {url_address(value)} is {NO_INDICATOR_ADDRESS}"
    if kind == "email" and not email_is_publishable(value):
        return HOST_TEST_FOUND.format(reason=email_failure(value))
    if kind not in ("domain", "url", "ip", "email"):
        return "the export has no object for this kind"
    example = example_domain(value.rpartition("@")[2] if kind == "email" else host)
    if example:
        return f"{example} is a name reserved for examples"
    if kind in ("domain", "url") and is_well_known_benign_host(host):
        return _of_its_category("it is a well-known benign host", host)
    if kind == "url" and on_a_denied_url_host(value):
        return "it is on a developer or package-registry host"
    if not alone and not (kind in ("domain", "url") and tor_hidden_service(host)):
        return ONLY_IN_A_TEXT
    if role:
        return ROLE_REASONS[role]
    if _is_benign_verdict(verdict):
        return "the verdict is Benign, which publishes no malicious indicator"
    if verdict == UNSTATED_VERDICT:
        return "the judge stated no verdict with a confidence"
    return ""


def _extraction_of(report: Any, kind: str, value: str) -> dict[str, Any]:
    """The rule's arguments for ``value`` where the sandbox extracted it, else ``{}``."""
    found = _memo(
        report,
        "extracted",
        lambda: {
            (one.kind, _value_key(one.kind, one.value)): one for one in extracted_addresses(report)
        },
    ).get((kind, _value_key(kind, value)))
    return extraction_kwargs(found) if found is not None else {}


def published_url_hosts(report: Any) -> dict[str, tuple[str, str]]:
    """``{host: (url, source)}`` for every URL this report publishes whose host is a name.

    The URLs of the network block the rule publishes, and the judge's URL
    values the rule publishes (source ``judge``), in that order; one that no
    answer of the run holds is refused (``row_entries.held_in_no_answer``) and
    carries none. The first URL to carry a host is the one named. An address
    host is not a name and is not carried: it is an ``ip`` row's to answer.
    Built once per reading (:func:`one_reading`).
    """
    return _memo(report, "url_hosts", lambda: _published_url_hosts(report))  # type: ignore[no-any-return]


def _published_url_hosts(report: Any) -> dict[str, tuple[str, str]]:
    from malspark.reporting.row_entries import held_in_no_answer

    out: dict[str, tuple[str, str]] = {}
    # Where some answer's text was not kept the table publishes it and says so.
    all_read = isinstance(report, MalwareReport) and not report.answers_not_searched

    def _carry(url: str, source: str) -> None:
        host = url_host(url)
        if not host or not host_is_public(host):
            return
        if all_read and held_in_no_answer(report, "url", url, source):
            return
        try:
            ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            out.setdefault(host, (url, source))

    network = _field(report, "network")
    for row in (_field(network, "urls") or []) if network is not None else []:
        url = str(_field(row, "url") or "").strip()
        source = str(_field(row, "source") or "strings")
        # The answer the URL's own row prints, a value the launch supplied among it.
        if url and publishes(
            publish_answer(
                "url",
                url,
                source,
                _host_reputation(report, url_host(url)),
                report=report,
                **{**emulation_kwargs(report, "url", url), "verdict": stated_verdict(report)},
            )
        ):
            _carry(url, source)
    for one in extracted_addresses(report):
        if one.kind == "url" and publishes(extracted_answer(report, one)):
            _carry(one.value, EXTRACTED_SOURCE)
    judged = [
        str(_field(item, "value") or "").strip()
        for item in _field(report, "judge_indicators") or []
        if str(_field(item, "kind") or "") == "url"
    ]
    if judged:
        corroborating = _corroborating_values(report)
        for url in judged:
            if url and publishes(judge_value_answer(report, "url", url, corroborating)):
                _carry(url, "judge")
    return out


def _recorded_by_the_sandbox(source: Any) -> bool:
    """Whether a row's source is the sandbox's own record."""
    return str(source or "").strip().lower() == "sandbox"


def _kept_by_a_model(kept_by: str) -> str | None:
    return f"kept as an indicator by {kept_by}" if kept_by else None


def _kept_with_the_fact(kept_by: str, unattributed: str, kept_address: str = "") -> str | None:
    """A model's keep, with the sandbox's fact it was kept against beside it.

    ``kept_address`` names the address a URL row stands on when the keep was
    of that address, not of the URL: the reason says whose keep it is.
    """
    kept = _kept_by_a_model(kept_by)
    if kept and kept_address:
        kept = f"its address {kept_address} was {kept}"
    return f"{kept}; {unattributed}" if kept and unattributed else kept


# What a judge's keep of a value the sandbox attributes no flow of the sample to
# stands on: the judge's answer to the question that told it the sandbox's fact
# (``validation.unattributed_indicator_violations``), and nothing less.
JUDGE_KEPT_WHEN_TOLD = "the judge when asked with the sandbox's fact"
# The same keep of a URL the judge named itself, answered about its host.
JUDGE_KEPT_WHEN_TOLD_OF_ITS_HOST = "the judge when asked with its host's fact"
# The keep of a registry value whose key the judge named, answered about the
# values the sandbox recorded under that key.
JUDGE_KEPT_WHEN_TOLD_OF_ITS_KEY = "the judge when asked with the facts of the values under its key"
_JUDGE_KEPT_WHEN_TOLD = frozenset(
    {
        JUDGE_KEPT_WHEN_TOLD,
        JUDGE_KEPT_WHEN_TOLD_OF_ITS_HOST,
        JUDGE_KEPT_WHEN_TOLD_OF_ITS_KEY,
    }
)
# Why a judge's keep of such a value publishes nothing, by what the run summary
# records: the question first raised by the judge's last answer, with no turn
# left to ask it; or no question recorded at all (a report stored before the
# question existed, or a verdict with no readable network record).
JUDGE_NOT_ASKED_IN_TIME = (
    "the judge wrote it in its last answer, and no turn was left to ask it with this fact"
)
JUDGE_QUESTION_NOT_RECORDED = "no question with this fact is recorded for this run"
# The same keep in a run whose stored ``validation.feedback`` is ``record_only``:
# no finding was put to the judge, so no turn was missing either.
JUDGE_NOT_ASKED_WITH_THE_FACT = "the judge was not asked about it with this fact"

# A value past the ones a question about its key names.
KEY_QUESTION_LEFT_IT_OUT = "the question about that key did not name this value"

# The states the run summary gives a judge's keep of such a value.
FACT_ANSWERED = "answered"
FACT_ASKED_TOO_LATE = "last answer"
FACT_NOT_ASKED = "not asked"
FACT_NOT_RECORDED = ""


def judge_not_told(why: str, what: str = "it") -> str:
    """The reason a judge's keep publishes nothing: what its indicator names, and why."""
    return f"the judge's indicator names {what}, and {why}, so its keep publishes nothing"


def _judge_answered_the_fact(report: Any, subject: str) -> str:
    """What the run summary records of the judge's question about ``subject``.

    :data:`FACT_ANSWERED` when the judge was asked with the sandbox's fact and
    kept its indicator (``validation.kept_after_the_sandbox_fact``),
    :data:`FACT_ASKED_TOO_LATE` when the question was first raised by its last
    answer (``asked: "false"``), :data:`FACT_NOT_ASKED` for that row in a run
    whose stored ``validation.feedback`` is ``record_only``, where nothing was
    asked at all, and :data:`FACT_NOT_RECORDED` when no question about it is
    recorded. A stored subject naming a registry key by its hive's short name is
    the question about that key. Read from the run summary being rendered, never from the live
    settings: a stored run is exported again later.
    """
    from malspark.pipeline.validation import UNATTRIBUTED_INDICATOR_CODE

    subject = _subject_as_keyed(subject)
    summary = _field(report, "run_summary")
    validation = summary.get("validation") if isinstance(summary, dict) else None
    asked = [
        (_subject_as_keyed(str(row.get("subject") or "")), row)
        for row in (validation.get("unresolved") if isinstance(validation, dict) else None) or []
        if isinstance(row, dict) and row.get("code") == UNATTRIBUTED_INDICATOR_CODE
    ]
    # A run stored its subjects in one case where a value now keeps its own.
    rows = [row for held, row in asked if held == subject] or [
        row for held, row in asked if held == subject.lower()
    ]
    if any(
        str(row.get("answered") or "") == "true" and str(row.get("asked") or "") != "false"
        for row in rows
    ):
        return FACT_ANSWERED
    if any(str(row.get("asked") or "") == "false" for row in rows):
        from malspark.pipeline.feedback_mode import RECORD_ONLY

        if isinstance(validation, dict) and str(validation.get("feedback") or "") == RECORD_ONLY:
            return FACT_NOT_ASKED
        return FACT_ASKED_TOO_LATE
    return FACT_NOT_RECORDED


def _subject_as_keyed(subject: str) -> str:
    """A question's subject with a registry path under the key it has now, one kind for all.

    One path is one question, whether the pattern asked about wrote it as a
    key or as a value of one.
    """
    kind, _, value = subject.partition(":")
    return f"registry:{_value_key(kind, value)}" if kind in REGISTRY_KINDS else subject


def question_subject(kind: str, key: str) -> str:
    """The subject validation asks the judge about a value under, the keep read the same way.

    A URL is asked under its host, an address or a name
    (``validation.unattributed_indicator_violations``); every other value
    under itself.
    """
    if kind != "url":
        return f"{kind}:{key}"
    host = url_host(key).strip("[]")
    if not host:
        return f"{kind}:{key}"
    host_kind = "ip" if _parses_as_an_address(host) else "domain"
    return f"{host_kind}:{_value_key(host_kind, host)}"


def _the_judge_s_keep(
    report: Any,
    kind: str,
    key: str,
    said: dict[str, str],
    *,
    what: str = "it",
    its_key: str = "",
) -> dict[str, str]:
    """``said`` with the judge's keep standing only on its answer to the sandbox's fact.

    A row with an ``unattributed`` fact that the judge's indicator names keeps
    it only when the judge was asked with that fact and kept the indicator; the
    keep is then named as such. A keep it was never asked about is taken out of
    ``kept_by`` and stated (``untold``), naming ``what`` the judge's indicator
    names. Every other keep passes through. The answer is read under the
    subject the question named (:func:`question_subject`): a URL's is its
    host's, and a URL kept so is named as kept with its host's fact.
    ``its_key`` is the key of a registry value the judge named by its key
    alone: the question asked about that key is then the value's.
    """
    if not said.get("unattributed") or said.get("untold"):
        # No fact to ask about, or the row already carries the answer (a URL
        # takes its address's, decided under the address).
        return said
    kept = [by for by in str(said.get("kept_by") or "").split(", ") if by]
    if _JUDGE_KEPT_WHEN_TOLD & set(kept):
        return said
    judge = [by for by in kept if by.startswith("the judge")]
    if not judge:
        return said
    others = [by for by in kept if not by.startswith("the judge")]
    out = dict(said)
    subject = question_subject("registry", its_key) if its_key else question_subject(kind, key)
    state = _judge_answered_the_fact(report, subject)
    if state == FACT_ANSWERED:
        own = subject == f"{kind}:{key}"
        told = JUDGE_KEPT_WHEN_TOLD if own else JUDGE_KEPT_WHEN_TOLD_OF_ITS_HOST
        if its_key:
            told = JUDGE_KEPT_WHEN_TOLD_OF_ITS_KEY
        out["kept_by"] = ", ".join([told, *others])
    else:
        out["kept_by"] = ", ".join(others)
        why = {
            FACT_ASKED_TOO_LATE: JUDGE_NOT_ASKED_IN_TIME,
            FACT_NOT_ASKED: JUDGE_NOT_ASKED_WITH_THE_FACT,
        }.get(state, JUDGE_QUESTION_NOT_RECORDED)
        out["untold"] = judge_not_told(why, what)
    return out


# How many of the values recorded under one key a question names: one it does
# not name is not asked about, and the question says how many those are.
_VALUES_ASKED = 20


def _key_form(key: Any) -> str:
    """A key in the one form its spellings share: no hive, one case, the 32-bit copy as the key.

    A judge writes the plain key (``HKCU\\...\\Run``) for a value the sandbox
    recorded under the guest user's own hive or in the 32-bit copy.
    """
    from malspark.reporting.stated_host_values import _hiveless

    return _hiveless(full_hive(key))


def _untold_under(report: Any, key: str) -> list[tuple[str, RegistryPlace]]:
    """``(value key, value)`` of each value under ``key`` that is not the sample's tree's own."""
    index = _sandbox_host_index(report)
    return [
        (one, value)
        for one, value in _values_under_keys(report).get(_key_form(key), {}).items()
        if index.get(("registry_value", one))
    ]


def _values_under_keys(report: Any) -> dict[str, dict[str, RegistryPlace]]:
    """``{key: {value key: value}}`` for each named value the sandbox recorded being written.

    Each key in the form its spellings share (:func:`_key_form`).
    """

    def _build() -> dict[str, dict[str, RegistryPlace]]:
        out: dict[str, dict[str, RegistryPlace]] = {}
        wrote = [
            (_field(mod, "key"), _field(mod, "value_name"))
            for mod in _field(_field(report, "dynamic"), "registry_mods") or []
            if _field(mod, "operation") in ("create", "modify")
        ]
        wrote += [
            (_field(mech, "target"), _field(mech, "value_name"))
            for mech in _field(report, "persistence") or []
            if _field(mech, "kind") == "registry_run"
        ]
        for at, name in wrote:
            if at and name:
                value = RegistryPlace("registry_value", *registry_record(at, name))
                under = out.setdefault(_key_form(value.key), {})
                under.setdefault(_value_key("registry_value", value.path), value)
        return out

    return _memo(report, "values_under_keys", _build)  # type: ignore[no-any-return]


def _judge_s_key_of(report: Any, key: str) -> str:
    """The key every host has that the judge named and the value of ``key`` stands under, or ``""``.

    The first one the judge was asked about and kept, where several of its
    spellings name that key, else the first.
    """

    def _build() -> dict[str, list[str]]:
        named: dict[str, list[str]] = {}
        for item in _judge_items(report):
            value = str(_field(item, "value") or "")
            if _field(item, "kind") == "registry" and catalogue_registry_reason("registry", value):
                named.setdefault(_key_form(value), []).append(_value_key("registry", value))
        return named

    def _forms() -> dict[str, str]:
        held = _values_under_keys(report)
        return {one: form for form, values in held.items() for one in values}

    named: dict[str, list[str]] = _memo(report, "judge_s_catalogue_keys", _build)
    if not named:
        return ""
    forms: dict[str, str] = _memo(report, "forms_of_the_values", _forms)
    keys = named.get(forms.get(key, ""), [])
    for one in keys if len(keys) > 1 else ():
        if _judge_answered_the_fact(report, question_subject("registry", one)) == FACT_ANSWERED:
            return one
    return keys[0] if keys else ""


def _fact_of_the_values_under(report: Any, key: str) -> str:
    """What the judge is told of a key every host has: the values written under it, by name.

    ``""`` where every value the sandbox recorded under it is the sample's own
    or none is recorded: the key itself is no indicator, and each such value
    has its own row. Else the values no record attributes to the sample's
    tree, by their names and with why, the first :data:`_VALUES_ASKED` of them,
    and by the key the sandbox recorded where that is spelled otherwise (another
    hive's, or the 32-bit copy).
    """
    untold = _untold_under(report, key)
    if not untold:
        return ""
    index = _sandbox_host_index(report)
    by_why: dict[tuple[str, str], list[str]] = {}
    for one, value in untold[:_VALUES_ASKED]:
        same = _value_key("registry", value.key) == _value_key("registry", key)
        under = "it" if same else f"'{value.key}'"
        why = index[("registry_value", one)]
        by_why.setdefault((under, why), []).append(f"'{value.name}'")
    parts = [
        f"the sandbox recorded the value{'s' if len(names) > 1 else ''} {' and '.join(names)} "
        f"written under {under} and {why}"
        for (under, why), names in by_why.items()
    ]
    left = len(untold) - _VALUES_ASKED
    if left > 0:
        parts.append(f"{left} more values under it are not named here and are not asked about")
    wrote = _host_records(report).wrote
    under_it = _values_under_keys(report)[_key_form(key)]
    own = sum(("registry_value", one) in wrote for one in under_it)
    if own:
        parts.append(
            f"a process of the sample's process tree wrote {own} other "
            f"value{'s' if own > 1 else ''} under it"
        )
    named = len(under_it) - len(untold) - own
    if named:
        parts.append(
            f"a signature names a process of the sample's process tree with {named} other "
            f"value{'s' if named > 1 else ''} under it, which does not say that it wrote "
            f"{'them' if named > 1 else 'it'}"
        )
    return "; ".join(parts)


def sandbox_facts_for_the_judge(
    network: Any,
    dynamic: Any = None,
    persistence: Any = None,
    sample: Any = None,
    *,
    ledger: Iterable[Any] | None = None,
    cited: Iterable[str] = (),
) -> Any:
    """``(kind, value) -> fact`` for the judge's question, or ``None`` with no sandbox block.

    The sandbox's fact about a value it recorded and attributes no flow of the
    sample to, in the publish rule's own words (:func:`sandbox_row_kwargs`),
    and ``""`` for any other value. A file, a digest, a key or a mutex the
    sandbox recorded and no record of which names a process of the sample's
    tree has its fact too (:func:`sandbox_host_kwargs`), when it is a value
    the rule could publish at all (:func:`_host_value_could_publish`): the same
    keep, against the same kind of fact, decides it. A Run key one of the
    run's ``persistence`` mechanisms names answers for the processes that
    wrote it like any other, and a key every Windows host has for the values
    written under it (:func:`_fact_of_the_values_under`). A file, a digest, a
    key, a mutex or a mailbox no record is of, which the sandbox's records or an
    entry of ``ledger`` only mention (a command line, a read, another
    process's record), has that as its fact (:func:`_only_mentioned`), and so
    has one held by an entry that could confirm it and no claim cites:
    ``cited`` holds the ids the run's claims cite, as the publish rule reads
    them once the report is built. ``sample`` is the
    routed identity (``file_name``, ``sha256``) the sample's process tree is
    found by (:func:`sample_process_tree`); without it no process is the sample's.
    Its ``digests`` are what else the run holds the sample by.
    Read from the blocks the report will be built from, before the judge's
    verdict exists, so nothing about the judge's own keep is in it. The
    lookups are built once here, so asking about every value of a bundle reads
    each block once.
    """
    if network is None and dynamic is None:
        return None
    from types import SimpleNamespace

    known = sample if isinstance(sample, Mapping) else {}
    own = _own_digests(known, dynamic)
    identity = {
        "file_name": str(known.get("file_name") or ""),
        "hashes": {"sha256": str(known.get("sha256") or "")},
    }
    facts = SimpleNamespace(
        network=network,
        dynamic=dynamic,
        persistence=persistence,
        identity=identity,
        judge_indicators=[],
        run_summary={},
    )
    with one_reading(facts):
        reading = _READING.get()
        _network_index(facts)
        host_index = _sandbox_host_index(facts)
    entries = list(ledger or ())
    claimed = frozenset(str(one) for one in cited)

    def _fact(kind: str, value: str) -> str:
        try:
            # Every row through the reading the lookups were built in.
            token = _READING.set(reading)
            try:
                if kind not in ASKED_HOST_KINDS:
                    return str(sandbox_row_kwargs(facts, kind, value).get("unattributed") or "")
                if kind == "hash" and value.strip().lower() in own:
                    # The sample's own digest is its identity, whatever holds it.
                    return ""
                kind = kind_as_recorded(facts, kind, value)
                if kind == "registry" and catalogue_registry_reason(kind, value):
                    return _fact_of_the_values_under(facts, value)
                if not _host_value_could_publish(kind, value):
                    return ""
                why = _host_fact(host_index, kind, value)
                if why and _by_indicators_alone(facts, kind, value):
                    # Not refused where a record that counts holds the value.
                    said = _mentioned_in_the_run(facts, entries, claimed, kind, value)
                    return "" if said is None else why
                if why is not None:
                    return why
                return _mentioned_in_the_run(facts, entries, claimed, kind, value) or ""
            finally:
                _READING.reset(token)
        except Exception as exc:  # noqa: BLE001 — a fact not read asks nothing
            logger.debug("stix_renderer: no sandbox fact for a judge value (%s).", exc)
            return ""

    return _fact


def _own_digests(known: Mapping[str, Any], dynamic: Any) -> frozenset[str]:
    """Every digest the run holds of the sample, lower case: what no question is asked about.

    The routed SHA-256, the digests the identity tools gave (``digests``), and
    those of a file the sandbox recorded whose record holds one of them.
    """
    own = {str(known.get("sha256") or ""), *(str(one) for one in known.get("digests") or ())}
    own = {one.strip().lower() for one in own if one.strip()}
    for op in _field(dynamic, "file_operations") or []:
        if isinstance(op, Mapping):
            held = {str(op.get(name) or "").strip().lower() for name in _DIGEST_FIELDS} - {""}
            if held & own:
                own |= held
    return frozenset(own)


# The digests a record of a file names it by.
_DIGEST_FIELDS = ("md5", "sha1", "sha256", "sha512")


def _host_value_could_publish(kind: str, value: str) -> bool:
    """The class half of the rule for a host value: a file, a whole digest, a key or a mutex.

    What :func:`indicator_publish_reason` and :func:`publish_answer` refuse a
    host value of each kind for before any source is read, as the address and
    host classes are for a network value. A value no keep could publish is
    not asked about.
    """
    if kind == "path":
        return path_names_a_file(value)
    if kind == "hash":
        return _is_a_whole_digest(value)
    if kind == "email":
        return email_is_publishable(value)
    if kind in REGISTRY_KINDS and catalogue_registry_reason(kind, value):
        return False
    return kind in _PATTERNED_KINDS and indicator_pattern(kind, value) is not None


def _recovery_refusal(recovered: str, verdict: Any, host: str) -> str:
    """Why a recovery does not admit a value, in the rule's words, or ``""`` when it would."""
    if not recovered:
        return ""
    if _is_benign_verdict(verdict):
        return f"{recovered}, but the verdict is Benign, which publishes no malicious indicator"
    if verdict == UNSTATED_VERDICT:
        return f"{recovered}, but the judge stated no verdict with a confidence"
    if is_well_known_benign_host(host):
        return f"{recovered}, but it is a well-known benign host"
    return ""


def _recovered_and_held(host: str, recovered: str, verdict: Any, unattributed: str) -> str | None:
    """A sandbox row the sample's tree is not said to have made, that a recovering tool also read.

    The sample hid the value and the guest reached it, which is more than
    either says alone: the recovery admits the row as it would the value on
    its own, under every refusal it has (a Benign or unstated verdict, a
    well-known host or public resolver, a value also in the plain strings,
    for which no recovery is passed), and the reason states both facts.
    """
    admitted = _emulation_admits(host, recovered, verdict)
    return f"{admitted}; {unattributed}" if admitted else None


# The source of a row an analyst's listing gave, of any kind.
ANALYST_SOURCE = "analyst"


def listed_only_by_an_analyst(kind: str, source: Any) -> bool:
    """Whether a row, of any kind, stands on nothing but an analyst's listing."""
    return str(source or "").strip().lower() == ANALYST_SOURCE


def _could_be_infrastructure(kind: str, value: str, source: Any) -> bool:
    """The class questions an analyst's row answered before the judge's naming decided it."""
    if kind == "ip":
        return address_is_publishable(value, source)
    return host_is_public(url_host(value) if kind == "url" else value)


# The keep test of a row waiting for the judge: the judge's, where an analyst
# listed the value, and every model's where none did.
JUDGE_DID_NOT_KEEP = "the judge did not keep it as an indicator"
NO_MODEL_KEPT = "no model kept it as an indicator"


def _mentioned(mentioned_by: str) -> str:
    """The fact that names who mentions a value and does not keep it, or ``""``."""
    return f"{mentioned_by} mentions it and does not keep it" if mentioned_by else ""


def not_kept_reason(
    why: str, mentioned_by: str = "", listed_by: str = "", recovery: str = ""
) -> PublishAnswer:
    """The ``no:`` a row waiting for the judge reads, naming who listed or mentioned it.

    Refusing parts: ``why``, then the keep test (the judge's where an analyst
    lists the value, every model's where none does), then a recovery's own
    refusal where a recovering tool read the value too. Facts: who lists it,
    and that a listing does not change what the sandbox recorded; who mentions
    it. Where nothing but the keep test qualifies them, who mentions it is
    said in brackets right after it.
    """
    keep = JUDGE_DID_NOT_KEEP if listed_by else NO_MODEL_KEPT
    lister = (
        f"{listed_by} lists it, and a listing does not change what the sandbox recorded about it"
        if listed_by
        else ""
    )
    return refused(
        why,
        keep,
        recovery,
        facts=(lister, _mentioned(mentioned_by)),
        bracketed=not listed_by and not recovery,
    )


# What the rule says of a public DNS resolver, which it never publishes.
PUBLIC_RESOLVER = "a public DNS resolver, which this run never publishes, whoever names it"


def public_resolver_reason(
    unattributed: str = "", listed_by: str = "", mentioned_by: str = ""
) -> PublishAnswer:
    """The ``no:`` a public DNS resolver reads: the resolver, the sandbox's fact, who listed
    it, who mentioned it (T-782b). The resolver is the test that refuses it, whoever names it;
    the rest are facts."""
    return refused(
        PUBLIC_RESOLVER,
        facts=(
            unattributed,
            f"{listed_by} lists it" if listed_by else "",
            _mentioned(mentioned_by),
        ),
    )


# What the rule says of a row an analyst's listing gave (source ``analyst``),
# and the test that refuses it: a listing is no source.
ANALYST_LISTING = "its row is an analyst's listing"
LISTING_IS_NO_SOURCE = "the publish rule takes no listing as a source"


# What the search for a listed value covered: the run's whole ledger, or only
# the tool sections a stored report keeps; and each of them with nothing for
# the search to read (a run whose record holds no successful tool answer, a
# stored report that keeps no tool section).
SEARCHED_THE_RUN = "run"
SEARCHED_THE_REPORT = "report"
SEARCHED_NO_ANSWER = "run:none"
SEARCHED_NO_SECTION = "report:none"
# The publish rule's whole-value search for a listed value, by what it read:
# the kept text of every answer of the run that did not fail
# (``ledger_projection.tool_sightings``), or the tool sections a stored report
# built before that search keeps.
SEARCH_OF_THE_RUN = (
    "the publish rule's whole-value search of the kept text of the run's successful tool answers"
)
SEARCH_OF_THE_REPORT = (
    "the publish rule's whole-value search of the tool sections this report keeps"
)
QUERY_ANSWERS_APART = "which sets apart an answer to a call whose arguments hold it"
# What a capture's entry holds of a value that decides nothing (``reporting.asked_names``).
ASKED_OF_A_PEER = "what a capture's conversation asked its peer for"
# A search that read nothing gives no result: it says what it had to read.
SEARCH_READ_NO_ANSWER = (
    "the publish rule's whole-value search read no successful tool answer of the run"
)
NO_SECTION_TO_SEARCH = "this report keeps no tool section for the publish rule's search to read"


def search_found(seen_in: str, searched: str = SEARCHED_THE_RUN, asked_in: str = "") -> str:
    """What the publish rule's whole-value search for a listed value found, as a fact.

    The entries it found the value in (``seen_in``, as
    :func:`listed_value_sightings` writes them), or none; where it found it in
    none and set apart answers to calls whose arguments hold the value whole,
    or what a capture's conversations asked their peers for (``asked_in``,
    :func:`set_apart`), those by name, written as the found ones are. The
    search of the run's ledger says that it sets such answers apart, so a list
    of the entries it found claims nothing of an answer it set apart. It says
    what was searched and what the search gave, never what the run or a tool
    holds: the search reads whole values in the kept text of answers that did
    not fail. A search that had nothing to read (``SEARCHED_NO_ANSWER``,
    ``SEARCHED_NO_SECTION``) gives no result and says so; "found it in none"
    is said only where it read an answer or a section.
    """
    if searched == SEARCHED_NO_ANSWER:
        return SEARCH_READ_NO_ANSWER
    if searched == SEARCHED_NO_SECTION:
        return NO_SECTION_TO_SEARCH
    # The search of the run's ledger sets apart an answer to a call whose
    # arguments hold the value whole; that of a stored report's sections does not.
    search = (
        f"{SEARCH_OF_THE_RUN}, {QUERY_ANSWERS_APART},"
        if searched == SEARCHED_THE_RUN
        else SEARCH_OF_THE_REPORT
    )
    if seen_in:
        return f"{search} found it in {seen_in}"
    if asked_in:
        return f"{search} found it in none and set apart {asked_in}"
    return f"{search} found it in none"


def listing_reason(
    kind: str,
    listed_by: str = "",
    seen_in: str = "",
    searched: str = SEARCHED_THE_RUN,
    asked_in: str = "",
    *,
    judge_names_none: bool = False,
) -> PublishAnswer:
    """The ``no:`` a row an analyst's listing gave reads (source ``analyst``).

    Refusing parts: the listing, by whose it is, and the test that refuses
    it (a listing is no source); for a domain, an address or a URL, which the
    rule then asks as the string sweep's, the judge's keep as well. Facts:
    for any other kind, that the judge did not keep it, where the judge's
    indicators were read and none names it (``judge_names_none``,
    :func:`judge_names_none_of`); then what the publish rule's whole-value
    search for the value found (:func:`search_found`). Neither decides.
    """
    who = f" ({listed_by})" if listed_by else ""
    network = kind in NETWORK_KINDS
    return refused(
        f"{ANALYST_LISTING}{who} and {LISTING_IS_NO_SOURCE}",
        JUDGE_DID_NOT_KEEP if network else "",
        facts=(
            JUDGE_DID_NOT_KEEP if judge_names_none and not network else "",
            search_found(seen_in, searched, asked_in),
        ),
    )


def judge_only_reason(
    searched: str = SEARCHED_THE_RUN,
    asked_in: str = "",
    peer_asked_in: str = "",
    not_searched: str = "",
    unread: int = 0,
    read_in_part: bool = False,
) -> PublishAnswer:
    """The ``no:`` a judge value reads when no row and no tool answer holds it.

    "No tool answer in this run holds it" is said only after the whole-value
    search of every answer (``SEARCHED_THE_RUN``); a report stored before the
    search was run for the judge's values says only that no tool answer it
    keeps holds it. An answer to a query for the value is named as that, and
    so is a capture that holds it only among what a conversation asked its
    peer for (``peer_asked_in``, :func:`peers_asked_in`). Where the run kept no
    text of an answer (``not_searched``, the report's ``answers_not_searched``),
    the search read the others, and the sentence says so. So it does of the
    indicators the sandbox's report counts and no signatures answer lists
    (``unread``), where that report was not read for them, or was read for a
    part of them (``read_in_part``).
    """
    if asked_in and peer_asked_in:
        unseen = (
            f"only the answer to a query for it ({asked_in}) and {ASKED_OF_A_PEER} "
            f"({peer_asked_in}) hold it"
        )
    elif peer_asked_in:
        unseen = f"only {ASKED_OF_A_PEER} holds it ({peer_asked_in})"
    elif asked_in:
        unseen = f"only the answer to a query for it holds it ({asked_in})"
    elif searched == SEARCHED_THE_RUN and not_searched:
        unseen = "no tool answer whose text this run kept holds it"
    elif searched == SEARCHED_THE_RUN:
        unseen = "no tool answer in this run holds it"
    else:
        unseen = "no tool answer this report keeps holds it"
    if not_searched:
        unseen += f" (the text of {not_searched} was not kept)"
    if unread:
        counted = f"{unread} indicator{'' if unread == 1 else 's'} that no signatures answer lists"
        unseen += (
            f" ({counted} {'was' if unread == 1 else 'were'} not read for it)"
            if read_in_part
            else f" (the sandbox's report counts {counted})"
        )
    return refused(
        f"named only by the judge's indicator; {unseen}, and no second source records it"
    )


def _answers_not_searched(report: Any) -> str:
    """The answers the run's whole-value search could not read, as ``ev_0002 (tool)`` each."""
    rows = [f"{eid} ({tool})" for eid, tool in _field(report, "answers_not_searched") or []]
    more = f" and {len(rows) - 5} more answers" if len(rows) > 5 else ""
    return ", ".join(rows[:5]) + more


def listed_value_sightings(report: Any, kind: str, value: str) -> tuple[str, str]:
    """Where the run's tools saw a listed value, as the rule names it, and what was searched.

    ``(words, searched)``: the entries whose answer holds the value whole,
    written ``ev_0002 (decompile_function)``, a comma between two (a ";" parts
    the reasons of an answer), or ``""``; and whether the
    search covered the run's whole ledger (the report's ``tool_sightings``,
    built at build time) or only the tool sections a stored report keeps,
    which :func:`search_found` names. A search that found nothing and had
    nothing to read says that instead: no answer of the run the search reads
    (:func:`answers_the_search_reads`), or no tool section the report keeps
    (:func:`_tool_section_texts`, the texts the section search reads).
    """
    from malspark.reporting.ledger_projection import searched_spelling, sighting_keys

    stored = _field(report, "tool_sightings")
    if isinstance(stored, dict):
        # Keyed by ``value_key``, or by the spelling a report stored before it.
        key = next((k for k in sighting_keys(kind, value) if k in stored), None)
        if key is not None:
            seen = [(str(eid), str(tool)) for eid, tool in stored[key]]
            words = ", ".join(f"{eid} ({tool})" for eid, tool in seen)
            read = bool(words or answers_the_search_reads(report))
            return words, SEARCHED_THE_RUN if read else SEARCHED_NO_ANSWER
    held = _section_sightings(report, searched_spelling(kind, value))
    words = ", ".join(f"{ids} ({tool})" for ids, tool in held)
    read = bool(words or _tool_section_texts(report))
    return words, SEARCHED_THE_REPORT if read else SEARCHED_NO_SECTION


def answers_the_search_reads(report: Any) -> list[str]:
    """The ids of the answers the run's whole-value search reads, from the report's index.

    The search (``ledger_projection.tool_sightings``) reads every entry of
    the ledger that repeats no earlier one and did not fail; the index
    (``builder.evidence_index_row``) keeps one row per entry of that same
    ledger with both facts, so this reads what the search read.
    """
    return [
        str(_field(row, "id"))
        for row in _field(report, "evidence_index") or []
        if _field(row, "ok") and not _field(row, "repeated_of")
    ]


def _searched_where(searched: str) -> str:
    """The record a search read: the run's ledger or a stored report's sections, held or empty."""
    return {SEARCHED_NO_ANSWER: SEARCHED_THE_RUN, SEARCHED_NO_SECTION: SEARCHED_THE_REPORT}.get(
        searched, searched
    )


def _tool_section_texts(report: Any) -> list[tuple[str, str, str]]:
    """The kept tool sections of a stored report as ``(ids, tool, lower-cased text)``.

    Joined and lower-cased once per reading (:func:`one_reading`): a table or an
    export asks about every listed value in turn, and joining every section
    again for each cost the report's size per value. Outside a reading nothing
    is held, so a report edited between two calls is read afresh.
    """

    def build() -> list[tuple[str, str, str]]:
        texts: list[tuple[str, str, str]] = []
        for section in _field(report, "sections") or []:
            origin = str(_field(section, "source") or "")
            if not origin.startswith("tool:"):
                continue
            text = " ".join(
                [
                    str(_field(section, "text") or ""),
                    *(str(cell) for row in _field(section, "rows") or [] for cell in row),
                ]
            ).lower()
            ids = ", ".join(str(i) for i in _field(section, "evidence_ids") or []) or "an entry"
            texts.append((ids, origin.removeprefix("tool:"), text))
        return texts

    held: list[tuple[str, str, str]] = _memo(report, "tool_section_texts", build)
    return held


def _section_sightings(report: Any, key: str) -> list[tuple[str, str]]:
    """The kept tool sections of a stored report that hold ``key`` whole, as ``(ids, tool)``."""
    found: list[tuple[str, str]] = []
    if not key:
        return found
    for ids, tool, text in _tool_section_texts(report):
        if whole_value_in(key, text):
            held = (ids, tool)
            if held not in found:
                found.append(held)
    return found


def _stored_network_record(report: Any, kind: str, key: str, row: Any = None) -> str:
    """The unattributed reason a stored report's network record gives a listed value, or ``""``.

    A report stored before the build searched every answer answers such a
    value the way a fresh build does: a capture conversation's or a flow
    table's address is an unattributed sandbox row, said by what the rule
    read in the flow rows to it where ``row`` carries that reading
    (:func:`unplaced_flow_reason`), and a name only the capture's TLS list
    holds is a capture-only name. Only such a report is read here, and it was
    stored before entries recorded their source, so its sections are read by
    their tools' names, as an entry with no source is.
    """
    if _field(report, "tool_sightings") is not None:
        return ""
    from malspark.reporting.ledger_projection import searched_spelling

    sighted = [
        {"tool": tool} for _ids, tool in _section_sightings(report, searched_spelling(kind, key))
    ]
    if kind == "ip" and any(
        tool_kinds.is_of(held, "evidence_bundles._NETWORK_SANDBOX_TOOLS") for held in sighted
    ):
        return unplaced_flow_reason(row)
    if kind == "domain" and any(tool_kinds.is_kind(held, "pcap") for held in sighted):
        return CAPTURE_TLS_NAME
    return ""


def _listing_kwargs(report: Any, kind: str, key: str, row: Any) -> dict[str, str]:
    """Who listed a row, whether the judge kept it, and where the run's tools saw it."""
    said = kept_kwargs(report, kind, key, row)
    recorded = _stored_network_record(report, kind, key, row)
    if recorded:
        said["unattributed"] = recorded
        return _the_judge_s_keep(report, kind, key, said)
    seen, searched = listed_value_sightings(report, kind, key)
    said["tool_search"] = searched
    if seen:
        said["seen_in"] = seen
    else:
        asked = set_apart(report, kind, key)
        if asked:
            said["asked_in"] = asked
    return said


def query_answers(report: Any, kind: str, value: str, *, as_found: bool = False) -> str:
    """The entries whose answer holds a listed value whose call's arguments hold it whole.

    Written ``ev_0004 get_domain_report``, or, ``as_found``, as the search's
    found entries are (``ev_0004 (get_domain_report)``,
    :func:`listed_value_sightings`).
    """
    return _recorded_entries(report, "tool_queries", kind, value, as_found=as_found)


def peers_asked_in(report: Any, kind: str, value: str, *, as_found: bool = False) -> str:
    """The captures that hold a value only among what their conversations asked their peers for.

    Read off the report's ``peers_asked`` and written as :func:`query_answers`
    writes the entries it names.
    """
    return _recorded_entries(report, "peers_asked", kind, value, as_found=as_found)


def _recorded_entries(report: Any, field: str, kind: str, value: str, *, as_found: bool) -> str:
    """The entries a report's map of values holds for one, by any key it may be held under."""
    from malspark.reporting.ledger_projection import sighting_keys

    recorded = _field(report, field)
    if not isinstance(recorded, dict):
        return ""
    key = next((k for k in sighting_keys(kind, value) if k in recorded), "")
    form = "{} ({})" if as_found else "{} {}"
    return ", ".join(form.format(eid, tool) for eid, tool in recorded.get(key) or [])


def set_apart(report: Any, kind: str, value: str) -> str:
    """What the search for a listed value found and set apart, as :func:`search_found` names it.

    The answers to calls whose arguments hold it (:func:`query_answers`), then
    the captures only whose conversations' names and requests do
    (:func:`peers_asked_in`), each by its entries; ``""`` for neither.
    """
    queried = query_answers(report, kind, value, as_found=True)
    asked = peers_asked_in(report, kind, value, as_found=True)
    return " and ".join(filter(None, [queried, asked and f"{ASKED_OF_A_PEER} in {asked}"]))


# What the rule says of a well-known benign name a published URL carries.
BENIGN_NAME_IN_A_URL = "a well-known benign name carried by a published URL"
# What it says of a tenant's name on shared hosting a published URL carries,
# with no evidence of its own.
TENANT_NAME_IN_A_URL = (
    "a tenant's name on shared hosting carried by a published URL, with no evidence of its own"
)


# Why a sandbox address row none of whose flows the rule placed in the
# sample's process tree is not the sample's own observation, by what the rule
# read in the flow rows to it (``NetworkIP.flow_reading``,
# :func:`unplaced_flow_reason`). One subject, the publish rule; no "," or ";"
# outside brackets, so a reader of the clause after a value reads it whole.
# A row read from a report stored before the reading was recorded, with no
# network entry of its job at hand, is said by the decision alone, and a
# made-by or disputed row by the processes the rule counted flows as made by,
# with no count of flows: a made-by row's list is set only where every flow to
# it is of its kind, so "its flows"; a disputed row's wherever any flow to it
# is disputed, so "flows to it", which claims nothing of the others. Where the
# rows of a count were read in more than one part view and in no whole one, the
# count is no count of flows: the sentence says "flow rows" or "any flow row",
# never "a flow" or "the flow". Where it read no flow row to the address, the
# sentence names the view it read, by the reading's record of the views read,
# and states beside it, from the same record, that the capture recorded a
# conversation with the address; a reading recorded before the views it read
# were names neither view nor capture. A word for word restatement of each
# form passes the restatement check (no two words it reads stand more than its
# gap apart, so the capture's fact follows "while", which it reads).
FLOW_NOT_PLACED = "the publish rule placed no flow to it inside the sample's process tree"
FLOW_RULE = "the publish rule "
FLOW_NO_ROW = "found no flow row to it"
FLOW_VIEW_READ = "read the sandbox's network {views} and "
FLOW_NO_VIEW = "read no network view of the sandbox"
FLOW_CAPTURED = " while the capture recorded a conversation with it"
FLOW_NO_ID = "read no process id from {flows} to it"
FLOW_NO_ID_UNCOUNTED = "any flow row"
FLOW_MADE_BY = "found {flows} to it made by {whose}"
FLOW_COUNTED = "counted its flows as made by {whose}"
FLOW_COUNTED_SOME = "counted flows to it as made by {whose}"
FLOW_ROWS_UNCOUNTED = "flow rows"
FLOW_UNPLACED = "did not place the {processes} {flows} to it {name} by id"
FLOW_OTHER_NO_ID = "read no process id from its other {flows}"
FLOW_OTHER_NO_ID_UNCOUNTED = "read no process id from any other flow row to it"
# The processes a clause names, beside it; a reader with little room takes
# each sentence without them first (:func:`address_flow_words`).
FLOW_LISTED = "{said} ({processes})"
# Before any of them where a view the rule read is not whole.
FLOW_PART_READ = "read only part of {views} and "
FLOW_READ_AS_PART = "read {views} as a part and "
# A file, a digest, a key or a mutex the sandbox recorded is the sample's own
# observation when the record names a process of the sample's tree; one that
# names none, or a process outside it, is the guest's as much as the sample's.
# Each sentence says what the publish rule found in the records it read of the
# value (:func:`_host_findings`), never what the whole report says: where no
# record it read names a process by a number or a name, it found none.
HOST_ROW_NONE_FOUND = "the publish rule found no process that {did} it"
# Where the records name numbers and none settles the writer, each number is
# said with what the rule found for it, by its field and its task.
HOST_ROW_NOT_PLACED = "the publish rule could not place the process that {did} it ({found})"
# What the rule found for a number, by where :meth:`ProcessTrees.place` put
# it; ``{numbers}`` names it by its field (``pid 1780``, ``pids 1536 and 908``,
# ``process id 5``, each with its task where the record states one) and
# ``{listing}`` the process list it was matched against.
HOST_FOUND_UNLISTED = (
    "matched {numbers} to no process of {listing} and that list states a guest pid for "
    "every process{of_task}"
)
# The task is named once, beside the number.
HOST_FOUND_UNDECIDED = (
    "could not decide whether {numbers} {is_listed} since {listing} does not state a guest "
    "pid for every process"
)
HOST_FOUND_UNSETTLED = "could not place {numbers} in or outside the sample's process tree"
HOST_FOUND_IN_TREE = "matched {numbers} to {which} of the sample's process tree"
HOST_FOUND_OUTSIDE = "matched {numbers} to {which} outside the sample's process tree"
# Where the listing names no process of the sample, being listed places nothing.
HOST_FOUND_NO_SAMPLE = (
    "matched {numbers} to {which} and found no process of the sample in the process list it read"
)
HOST_FOUND_DISPUTED = "matched {numbers} to {who} whose lineage the report's two facts dispute"
HOST_FOUND_NAME_OUTSIDE = "matched the process {names} to no process of the sample's process tree"
# A number a record of a further detonation names where no process list the
# rule read lists a process of that detonation.
HOST_FOUND_NO_LISTING = (
    "matched {numbers} to no process since it read no process list of detonation "
    "{detonation} that lists a process"
)
# The process list a number is matched against: the one the report is built from.
HOST_LISTING = "the process list it read"
# The field a record names its writer's number under, as the sentence names it.
_PID_FIELD_WORDS = {"pid": "pid", "pids": "pid", "process_id": "process id"}
# The host kinds that answer for the process that made them.
HOST_KINDS = frozenset({"hash", "path", "registry", "registry_value", "mutex"})
# The kinds the judge is asked about with a host record's fact: a mailbox is no
# record of its own, and a record may mention one.
ASKED_HOST_KINDS = HOST_KINDS | {"email"}
# Why a host row the sandbox recorded is not published on its own: the guest
# writes temporary files, zone keys and mutexes under every process, the
# sample's included, and only the judge's indicator says which of them mark
# the sample. A false mark costs more than a missed one.
HOST_ROW_NOT_NAMED = (
    "the sandbox recorded it, and a file, digest, key or mutex the sandbox recorded is "
    "published only as an indicator the judge names"
)
# What a published host row of the sample's tree stands on, beside the keep.
HOST_ROW_OF_THE_TREE = "the sandbox recorded it from the sample's process tree"
# A user agent, a JA3 or a JA3S the sandbox recorded is read out of the
# capture, and the report records no process beside it: it is the guest's
# traffic as much as the sample's, refused the way an unattributed flow is.
# None is published on its own record, and STIX has no object for one.
UNATTRIBUTED_CAPTURE_VALUE = (
    "the publish rule does not ask which process made the traffic it was read from"
)
# The kinds only a capture records.
CAPTURE_KINDS = frozenset({"user_agent", "ja3", "ja3s"})
# A kind no string sweep or listing stands for: published only where the code
# passes the value whole to an API argument of its role (``bound``).
BOUND_ONLY_KINDS = frozenset({"user_agent"})
# A bound value's refusal names the binding in short; its chain is in the row.
BOUND = "the code passes it whole to an API argument of its role"
NOT_BOUND = (
    "published only where the code passes it whole to an API argument that takes a user "
    "agent, and no such call is bound in this run"
)
# The keys a sandbox record names the process that made it under.
_PID_KEYS = ("pid", "process_id", "pids")
_PROCESS_KEYS = ("process", "process_name", "processes")


def _not_the_sample_s(record: Any, trees: ProcessTrees, did: str, unlisted: str = "") -> str | None:
    """Why a sandbox record is not the sample's: ``""`` when a process of its tree made it,
    ``None`` where it is unattributed, else the sentence of what the rule found.

    Decided by the record's pid when it names one, read as one process (its
    task where the record states one, the report's id or the guest's pid,
    :meth:`ProcessTrees.place`) against its task's tree; its image name is
    read only when it names no pid, because a common image the tree also runs
    (``explorer.exe``) would otherwise attribute every record of that name. A
    record naming a pid the listing does not settle is unattributed, and one
    naming a number no listed process answers to says so where every listed
    process it could name (its task's, where it states one) states its guest
    pid, and is unattributed where one of them states none. A record naming
    a process whose lineage the two lineage facts dispute is unattributed
    too, and says so naming the process in the network row's words for that
    case (:data:`MADE_BY_WHOM`). An unattributed record's sentence is written
    over every record of its value (:func:`_host_unattributed`). ``unlisted``
    names the further detonation whose tree ``trees`` is where that tree lists
    no process (:func:`_host_findings`).
    """
    from types import SimpleNamespace

    from malspark.schemas.sandbox_report import (
        WRITER_DISPUTED,
        WRITER_IN_TREE,
        WRITER_UNLISTED,
        WRITER_UNSETTLED,
    )

    names = trees.names
    if not isinstance(record, dict):
        return None
    by_pid: list[str] = []
    for key in _PID_KEYS:
        value = record.get(key)
        for one in value if isinstance(value, list) else [value]:
            if one not in (None, ""):
                by_pid.append(str(one).strip())
    if by_pid:
        task = str(record.get("task") or "") or None
        places = {trees.place(pid, task) for pid in by_pid}
        if WRITER_UNSETTLED in places:
            return None
        if WRITER_DISPUTED in places:
            named = list(dict.fromkeys(trees.disputed(pid, task) for pid in by_pid))
            said = made_by_reason(SimpleNamespace(disputed=[one for one in named if one]))
            return said or None
        if WRITER_IN_TREE in places:
            return ""
        if places == {WRITER_UNLISTED}:
            # A number no listed process answers to is one of none only where
            # every process the record could name states its guest pid; else
            # it may be the guest pid of one that states none.
            if trees.identities.states_every_guest_pid(task):
                return _host_matched([record], trees, did, unlisted)
            return None
        return _host_matched([record], trees, did, unlisted)
    by_name: list[str] = []
    for key in _PROCESS_KEYS:
        value = record.get(key)
        for one in value if isinstance(value, list) else [value]:
            if one not in (None, ""):
                by_name.append(str(one).strip())
    if not by_name:
        return None
    if any(name.lower() in names for name in by_name):
        return ""
    listed = list(dict.fromkeys(by_name))
    return "the publish rule " + HOST_FOUND_NAME_OUTSIDE.format(
        names=f"name{'s' if len(listed) > 1 else ''} {' and '.join(listed)}"
    )


def _names_the_sample(trees: ProcessTrees) -> bool:
    """Whether a listing names any process of the sample, or one that may be its."""
    return any(tree.names or tree.pids or tree.unsettled for tree in trees.by_task.values())


def _host_findings(records: list[Any], trees: ProcessTrees, unlisted: str = "") -> list[str]:
    """What the rule found for each number ``records`` name, one phrase per kind of finding.

    Every number every record names under a pid field (``_PID_KEYS``) is read,
    as a pid is (``sandbox_document.pid_of``: ``0`` and text are none), with
    its record's task, and placed (:meth:`ProcessTrees.place`). Numbers are
    grouped by what was found for them, their field and their task, in the
    order the records name them: no number is lost, and one number met under
    two tasks keeps each. ``unlisted`` names the further detonation whose tree
    ``trees`` is where that tree lists no process: a number no process answers
    to is then said to be matched to none since no process list of that
    detonation that lists a process was read (:data:`HOST_FOUND_NO_LISTING`).
    """
    from malspark.schemas.sandbox_document import pid_of
    from malspark.schemas.sandbox_report import (
        WRITER_DISPUTED,
        WRITER_IN_TREE,
        WRITER_OUTSIDE,
        WRITER_UNLISTED,
        WRITER_UNSETTLED,
    )

    groups: dict[tuple[str, str, str, str, bool], list[str]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        task = str(record.get("task") or "")
        for key in _PID_KEYS:
            value = record.get(key)
            for one in value if isinstance(value, list) else [value]:
                pid = pid_of(one)
                if not pid:
                    continue
                place = trees.place(pid, task or None)
                who = trees.disputed(pid, task or None) if place == WRITER_DISPUTED else ""
                # Whether the listing of the process's own task names the sample.
                foreign = trees.is_foreign(pid, task or None)
                held = groups.setdefault((place, who, _PID_FIELD_WORDS[key], task, foreign), [])
                if pid not in held:
                    held.append(pid)
    found: list[str] = []
    for (place, who, field, task, foreign), pids in groups.items():
        one = len(pids) == 1
        numbers = f"{field}{'' if one else 's'} {' and '.join(pids)}"
        of_task = f" of task {task}" if task else ""
        numbers += of_task
        if place == WRITER_UNLISTED and unlisted:
            found.append(HOST_FOUND_NO_LISTING.format(numbers=numbers, detonation=unlisted))
        elif place == WRITER_UNLISTED:
            words = (
                HOST_FOUND_UNLISTED
                if trees.identities.states_every_guest_pid(task or None)
                else HOST_FOUND_UNDECIDED
            )
            found.append(
                words.format(
                    numbers=numbers,
                    listing=HOST_LISTING,
                    of_task=of_task,
                    is_listed="is a listed process" if one else "are listed processes",
                )
            )
        elif place == WRITER_UNSETTLED:
            found.append(HOST_FOUND_UNSETTLED.format(numbers=numbers))
        elif place == WRITER_IN_TREE:
            which = "a process" if one else "processes"
            found.append(HOST_FOUND_IN_TREE.format(numbers=numbers, which=which))
        elif place == WRITER_OUTSIDE:
            which = "a listed process" if one else "listed processes"
            said = HOST_FOUND_OUTSIDE if foreign else HOST_FOUND_NO_SAMPLE
            found.append(said.format(numbers=numbers, which=which))
        elif place == WRITER_DISPUTED:
            found.append(HOST_FOUND_DISPUTED.format(numbers=numbers, who=who or "a process"))
    return found


def _host_matched(records: list[Any], trees: ProcessTrees, did: str, unlisted: str = "") -> str:
    """The definite sentence of a record the rule placed outside every tree, by what it matched."""
    found = _host_findings(records, trees, unlisted)
    if not found:
        return HOST_ROW_NONE_FOUND.format(did=did)
    return "the publish rule " + " and ".join(found)


def _host_unattributed(
    records: list[Any], trees: ProcessTrees, did: str, unlisted: str = ""
) -> str:
    """The sentence of a value no record of which the rule could place, over every record of it."""
    found = _host_findings(records, trees, unlisted)
    if not found:
        return HOST_ROW_NONE_FOUND.format(did=did)
    return HOST_ROW_NOT_PLACED.format(did=did, found=" and ".join(f"it {f}" for f in found))


class _Placer:
    """Each detonation's process tree, and what it says of a sandbox record's process.

    One reading of the report's process listings for every question that asks
    whose a record is: the host rows' (:func:`_sandbox_host_index`) and the
    second source's (:func:`_corroborating_values`, :func:`second_source_reads`).
    """

    def __init__(self, report: Any) -> None:
        from malspark.reporting.detonation_marks import detonation_named
        from malspark.reporting.ledger_projection import FIRST_DETONATION

        dynamic = _field(report, "dynamic")
        identity = _field(report, "identity")
        self._named = str(_field(identity, "file_name") or "")
        self._sha256 = str(_field(_field(identity, "hashes"), "sha256") or "")
        kept = _field(dynamic, "detonation_trees") or {}
        self._first = FIRST_DETONATION
        self.listings: dict[str, list[Any]] = {
            FIRST_DETONATION: list(_field(dynamic, "process_tree") or []),
            **{str(name): list(nodes or []) for name, nodes in kept.items()},
        }
        # A report that carries no ``detonation_trees`` places every record in
        # the job's own, as it was written. One whose indicators were read from
        # a further detonation's report, of which the ledger holds no answer,
        # has no tree of it and its records marked: they are placed nowhere.
        self._apart = bool(kept) or any(
            detonation_named(_field(mark, "detonation")) not in ("", FIRST_DETONATION)
            for record in _field(dynamic, "indicator_records") or []
            for mark in _field(record, "observed_in") or []
        )
        self._trees: dict[str, ProcessTrees] = {}
        self._images: dict[str, dict[str, bool]] = {}
        self._indicators: dict[tuple[str, str, str, str], str | None] = {}

    def unlisted(self, detonation: str) -> str:
        """``detonation`` where it is a further one whose tree lists no process, else ``""``."""
        if detonation == self._first or self.listings.get(detonation):
            return ""
        return detonation

    def tree(self, detonation: str) -> ProcessTrees:
        if detonation not in self._trees:
            self._trees[detonation] = sample_process_trees(
                self.listings.get(detonation, []), self._named, self._sha256
            )
        return self._trees[detonation]

    def marks(self, record: Any) -> list[str]:
        """The detonations a record is placed in: the ones it was observed in, else the job's."""
        from malspark.reporting.detonation_marks import detonation_named
        from malspark.reporting.ledger_projection import marks_of

        try:
            marks = marks_of(record)
        except ValueError:
            # A mark of no detonation's form names none: the job's own.
            marks = []
        stated = [
            (detonation_named(one.detonation) if self._apart else "") or self._first
            for one in marks
        ]
        return list(dict.fromkeys(stated)) or [self._first]

    def why(self, record: Any, mark: str, did: str) -> str | None:
        return _not_the_sample_s(record, self.tree(mark), did, self.unlisted(mark))

    def whose_indicator(self, record: Any, mark: str) -> str | None:
        """Whose process an indicator's record names: ``""`` for one of the sample's
        tree, the refusal for one outside it, ``None`` for any other.

        The process is one the report's list holds under its own id, so a number
        that is also another process's guest pid is read by the process's own
        guest pid. A process the listing does not hold, or does not settle, is
        placed nowhere, and nothing is outside a tree the listing of its own task
        does not name.
        """
        number, guest, task = (
            str(_field(record, name) or "") for name in ("process_id", "guest_pid", "task")
        )
        asked = (mark, number, guest, task)
        if asked not in self._indicators:
            self._indicators[asked] = self._whose(mark, number, guest, task)
        return self._indicators[asked]

    def _whose(self, mark: str, number: str, guest: str, task: str) -> str | None:
        from malspark.schemas.sandbox_report import WRITER_IN_TREE, WRITER_UNSETTLED

        trees = self.tree(mark)
        record = {"process_id": number, "task": task}
        place = trees.place(number, task or None)
        if place == WRITER_UNSETTLED and guest:
            record = {"pid": guest, "task": task}
            place = trees.place(guest, task or None)
        named = guest if "pid" in record else number
        if place == WRITER_IN_TREE:
            return ""
        if trees.is_foreign(named, task or None):
            why = self.why(record, mark, "named")
            return f"{why}; {_NAMED_BY_A_SIGNATURE}" if why else why
        return None

    def outside(self, record: Mapping[str, Any], mark: str) -> bool:
        """Whether every process ``record`` numbers is a listed one outside the tree.

        A listing that names no process of the sample places nothing outside it.
        """
        from malspark.schemas.sandbox_report import WRITER_OUTSIDE

        task = str(record.get("task") or "") or None
        pids = record.get("pids") or []
        trees = self.tree(mark)
        return (
            bool(pids)
            and _names_the_sample(trees)
            and all(trees.place(pid, task) == WRITER_OUTSIDE for pid in pids)
        )

    def is_the_sample_s(self, record: Any, marks: Sequence[str] = ()) -> bool:
        """Whether a process of the sample's tree made ``record``, in any detonation it is of."""
        return any(self.why(record, mark, "recorded") == "" for mark in marks or self.marks(record))

    def made_by(self, process: Any, marks: Sequence[str] = ()) -> bool:
        """Whether the process a view names, by its image or its number, is the sample's.

        An image names every listed process of that name: a common one
        (``svchost.exe``) is the sample's only where each of them is in its
        tree, in a detonation the record is of. A name no process list holds is
        read as any record's (:func:`_not_the_sample_s`).
        """
        record = _made_by(process)
        if "process" not in record:
            return self.is_the_sample_s(record, marks)
        name = _last_component(record["process"]).lower()
        listed = [self._of_the_tree(mark).get(name) for mark in marks or (self._first,)]
        if not any(found is not None for found in listed):
            return self.is_the_sample_s({"process": name}, marks)
        return any(bool(found) for found in listed)

    def _of_the_tree(self, detonation: str) -> dict[str, bool]:
        """Each listed image, lower case, with whether every process of it is of the tree."""
        if detonation not in self._images:
            images: dict[str, bool] = {}
            for node in self._nodes(detonation):
                name = _last_component(_field(node, "name")).lower()
                if name:
                    # A listed process without a number is known by its name alone.
                    own = (
                        self._is_of_the_tree(node, detonation)
                        if _field(node, "pid") not in (None, "")
                        else self.is_the_sample_s({"process": name}, (detonation,))
                    )
                    images[name] = images.get(name, True) and own
            self._images[detonation] = images
        return self._images[detonation]

    def _nodes(self, detonation: str) -> Iterator[Any]:
        stack = list(self.listings.get(detonation, []))
        while stack:
            node = stack.pop()
            stack.extend(_field(node, "children") or [])
            yield node

    def _is_of_the_tree(self, node: Any, detonation: str) -> bool:
        record = {"pid": _field(node, "pid"), "task": _field(node, "task")}
        return self.is_the_sample_s(record, (detonation,))

    def images(self) -> list[str]:
        """The image of each process of the sample's tree, in every detonation, as listed."""
        return [
            str(_field(node, "name") or "")
            for detonation in self.listings
            for node in self._nodes(detonation)
            if self._is_of_the_tree(node, detonation)
        ]


def _placer(report: Any) -> _Placer:
    placer: _Placer = _memo(report, "placer", lambda: _Placer(report))
    return placer


def _last_component(path: Any) -> str:
    return re.split(r"[\\/]", str(path or "").strip())[-1]


# The kind a sandbox's path is also looked up under by its last component, for
# a judge's indicator that names a file by its name alone.
_FILE_NAME = "file name"


# What an indicator's refusal says of its record: it is as often of a value
# opened as of one written.
_NAMED_BY_A_SIGNATURE = (
    "a signature names it with that process, which does not say that the process wrote it"
)


class _HostRecords(NamedTuple):
    """What the sandbox's records say of each host value they hold, by ``(kind, value key)``.

    ``why`` is why a value is not the sample's, ``""`` where nothing refuses it;
    ``wrote`` the values a record says the sample's tree wrote or created;
    ``only_indicators`` the values refused by the records of signatures'
    indicators alone, which no other record holds.
    """

    why: dict[tuple[str, str], str]
    wrote: frozenset[tuple[str, str]]
    only_indicators: frozenset[tuple[str, str]]


def _sandbox_host_index(report: Any) -> dict[tuple[str, str], str]:
    """``(kind, value key) -> why it is not the sample's`` for each host value the sandbox holds.

    ``""`` where nothing refuses the value, which is no statement that the
    sample's tree wrote it (:func:`writes_of_the_sample_s_tree`).
    """
    return _host_records(report).why


def _with_the_indicators(
    report: Any, placer: _Placer, recorded: dict[tuple[str, str], str]
) -> _HostRecords:
    """``recorded``, what the records of writes say, with what signatures' indicators say.

    An indicator names the process that did something with a value and does not
    say that it wrote it (``indicator_records``). One of a process of the
    sample's tree is enough to lift a refusal, and is never a write of the
    tree's. A value no other record holds is refused where every indicator of
    it names a process outside the tree in each detonation it was observed in;
    else it stays a value no record is of.
    """
    whose: dict[tuple[str, str], list[str | None]] = {}
    for record in _field(_field(report, "dynamic"), "indicator_records") or []:
        said = [placer.whose_indicator(record, mark) for mark in placer.marks(record)]
        for key in _indicator_keys(str(_field(record, "kind")), str(_field(record, "value"))):
            whose.setdefault(key, []).extend(said)
    why = dict(recorded)
    only: set[tuple[str, str]] = set()
    for key, said in whose.items():
        if key in recorded:
            if "" in said:
                why[key] = ""
        elif all(said):
            why[key] = str(said[0])
            only.add(key)
    wrote = frozenset(key for key, reason in recorded.items() if not reason)
    return _HostRecords(why, wrote, frozenset(only))


def _indicator_keys(kind: str, value: str) -> list[tuple[str, str]]:
    """What an indicator's value is looked up under, as a written one is.

    A path under its last component too, and a registry path under both kinds,
    since its form does not say whether it names a key or a value. Where data
    stood beside it, it is a value, and a record of its key as well.
    """
    if kind == "path":
        return [
            (kind, _value_key(kind, value)),
            (_FILE_NAME, _last_component(value).lower()),
        ]
    if kind not in REGISTRY_KINDS:
        return [(kind, _value_key(kind, value))]
    keys = [(one, _value_key(one, value)) for one in ("registry", "registry_value")]
    if kind == "registry_value":
        keys.append(("registry", _value_key("registry", value.rpartition("\\")[0])))
    return keys


def _host_records(report: Any) -> _HostRecords:
    """What the sandbox's records say of each host value, whoever made it.

    A value a record attributes to the sample's tree has no refusal: one such
    record is enough. A registry record is read by the pids of the calls the
    sandbox recorded writing the key (``RegistryMod.pids``); one with none
    names no process, so its key is not attributed. Otherwise the first
    definite reason a record gives, and where every record is unattributed,
    what the rule found over every record of the value
    (:func:`_host_unattributed`), against each detonation's tree.

    In a report that carries ``detonation_trees``, each record is placed
    against the process tree of the detonation it was observed in
    (``observed_in``): the job's own (``process_tree``) or a
    further one's (``detonation_trees``), never another detonation's. A record
    several detonations observed is placed in each of them. A further
    detonation the report keeps no process of (an empty tree, or none) places
    its records nowhere, and a record that names its writer's number has the
    sentence that no process list of it that lists a process was read (a
    record that names its writer only by a process name keeps its own
    sentence about the process name). A mark of no detonation's form names none: the
    record is the job's own detonation's. A report that carries no
    ``detonation_trees``, and no signature's indicator marked with a further
    detonation, places every record in the job's own, as it was
    written. In a launched
    detonation the launcher is not the sample: the platform's launch record
    says which process is the launcher's, so a record of its process is placed
    outside the sample's tree. A written path is also held under its last component
    (:data:`_FILE_NAME`), over every record of a file of that name. The
    indicators of signatures are read last (:func:`_with_the_indicators`).
    """

    def _build() -> _HostRecords:
        dynamic = _field(report, "dynamic")
        if dynamic is None and not _field(report, "persistence"):
            return _HostRecords({}, frozenset(), frozenset())
        placer = _placer(report)
        held: dict[tuple[str, str], tuple[str, list[str | None]]] = {}
        # The records of each value, by the detonation each is placed in.
        placed: dict[tuple[str, str], dict[str, list[Any]]] = {}

        def _put(kind: str, value: Any, record: Any, did: str) -> None:
            text = str(value or "").strip()
            if not text:
                return
            # A bare name says no system, and Windows, whose names fold, made most.
            folded = text.lower() if kind == _FILE_NAME else _value_key(kind, text)
            key = (kind, folded)
            _did, whys = held.setdefault(key, (did, []))
            for mark in placer.marks(record):
                placed.setdefault(key, {}).setdefault(mark, []).append(record)
                whys.append(placer.why(record, mark, did))

        for op in list(_field(dynamic, "file_operations") or []):
            if not isinstance(op, dict):
                continue
            if op.get("operation") == "write":
                _put("hash", op.get("sha256"), op, "wrote")
                _put("path", op.get("path"), op, "wrote")
                _put(_FILE_NAME, _last_component(op.get("path")), op, "wrote")
            elif op.get("operation") == "mutex":
                _put("mutex", op.get("name"), op, "created")

        def _put_registry(at: Any, name: Any, writers: dict[str, Any]) -> None:
            # A value's record says who wrote under its key as well.
            under, called, path = registry_record(at, name)
            if called:
                _put("registry_value", path, writers, "wrote")
                _put("registry", under, writers, "wrote")
            else:
                _put(kind_as_recorded(report, "registry", at), at, writers, "wrote")

        for mod in list(_field(dynamic, "registry_mods") or []):
            if _field(mod, "operation") in ("create", "modify"):
                writers = {"pids": _field(mod, "pids")}
                _put_registry(_field(mod, "key"), _field(mod, "value_name"), writers)
        for mech in _field(report, "persistence") or []:
            # A Run key a persistence mechanism names answers for its writer
            # as the sandbox's own record of the key does.
            if _field(mech, "kind") == "registry_run":
                writers = {"pids": _field(mech, "pids") or []}
                _put_registry(_field(mech, "target"), _field(mech, "value_name"), writers)
        out: dict[tuple[str, str], str] = {}
        for key, (did, whys) in held.items():
            if "" in whys:
                out[key] = ""
                continue
            definite = next((why for why in whys if why), None)
            out[key] = definite or " and ".join(
                dict.fromkeys(
                    _host_unattributed(records, placer.tree(mark), did, placer.unlisted(mark))
                    for mark, records in placed[key].items()
                )
            )
        return _with_the_indicators(report, placer, out)

    records: _HostRecords = _memo(report, "host_records", _build)
    return records


def _host_fact(index: Mapping[tuple[str, str], str], kind: str, value: str) -> str | None:
    """What the sandbox's records say of a host value the judge names (:func:`_sandbox_host_index`).

    A file named by its name alone is every recorded file of that name: the
    sample's where one of them is, else another's for the reason they give.
    A registry path is asked under the kind it is recorded as
    (:func:`kind_as_recorded`). ``None`` where no record holds it.
    """
    why = index.get((kind, _value_key(kind, value)))
    if why is None and kind == "path" and _last_component(value) == value.strip():
        why = index.get((_FILE_NAME, value.strip().lower()))
    return why


def sandbox_host_kwargs(
    report: Any, kind: str, value: str, *, by_name: bool = False
) -> dict[str, str]:
    """``unattributed``, ``kept_by`` and ``untold`` for a host value the sandbox recorded.

    Empty for a value the sandbox did not record. A host row is published
    only as an indicator the judge names (:data:`HOST_ROW_NOT_NAMED`): a value
    a record attributes to the sample's tree carries the judge's keep, or none,
    and a value no record attributes is the judge's only by its answer to the
    question that told it that fact, exactly as an unattributed flow is
    (:func:`_the_judge_s_keep`). The sandbox's own record of the value is never
    its second source. ``by_name`` asks a file named by its name alone, as a
    judge's indicator may, of every recorded file of that name
    (:func:`_host_fact`). A value signatures' indicators alone refuse is not
    refused where the run holds it by another way (:func:`_held_another_way`).
    """
    if kind not in HOST_KINDS:
        return {}
    kind = kind_as_recorded(report, kind, value)
    key = _value_key(kind, value)
    index = _sandbox_host_index(report)
    why = _host_fact(index, kind, value) if by_name else index.get((kind, key))
    if why is None:
        return {}
    if _by_indicators_alone(report, kind, value) and _held_another_way(report, kind, value):
        return {}
    kept = kept_kwargs(report, kind, key)
    its_key = ""
    if kind == "registry_value" and not kept["kept_by"]:
        # The judge naming a key every host has points at what was written
        # under it: the value carries the keep, the key is never published.
        its_key = _judge_s_key_of(report, key)
        if its_key:
            kept["kept_by"] = "the judge's indicator on its key"
    if not why:
        return kept
    said = {"unattributed": why, **kept}
    if its_key:
        asked = {one for one, _path in _untold_under(report, its_key)[:_VALUES_ASKED]}
        if key not in asked:
            why = judge_not_told(KEY_QUESTION_LEFT_IT_OUT, "its key")
            return {**said, "kept_by": "", "untold": why}
    what = "its key" if its_key else "it"
    return _the_judge_s_keep(report, kind, key, said, what=what, its_key=its_key)


def _by_indicators_alone(report: Any, kind: str, value: str) -> bool:
    """Whether the records of signatures' indicators alone refuse a value, as
    :func:`_host_fact` finds its record."""
    records = _host_records(report)
    key = (kind, _value_key(kind, value))
    if key not in records.why and kind == "path":
        key = (_FILE_NAME, value.strip().lower())
    return key in records.only_indicators


def _held_another_way(report: Any, kind: str, value: str) -> bool:
    """Whether the code passes a value to a call, or a second source of the run records it.

    An indicator of another process says that the process met the value, not
    that it made it, so it takes nothing from either.
    """
    if bound_kwargs(report, kind, value):
        return True
    record: SecondSources = _memo(report, "record", lambda: _corroborating_values(report))
    return bool(second_source(value, record, path=kind == "path"))


def writes_of_the_sample_s_tree(report: Any, kind: str, value: str) -> bool:
    """Whether a record names a process of the sample's tree as writing a host value.

    What the record says and no more: whether the run publishes the value is
    its row's answer. A signature's indicator names no writer.
    """
    kind = kind_as_recorded(report, kind, value)
    return (kind, _value_key(kind, value)) in _host_records(report).wrote


def is_another_process_s(report: Any, record: Any) -> bool:
    """Whether every process a registry record names is a listed one outside the sample's tree.

    ``record`` is a sandbox's own (``RegistryMod``, by its ``pids``) or a signature's
    indicator (``IndicatorRecord``, by its process). One that names no process,
    or one no listing holds, is no other process's.
    """
    placer = _placer(report)
    if _field(record, "process_id"):
        return all(placer.whose_indicator(record, mark) for mark in placer.marks(record))
    named = {"pids": list(_field(record, "pids") or [])}
    return all(placer.outside(named, mark) for mark in placer.marks(record))


def process_is_outside(report: Any, pid: Any, task: str, detonation: str) -> bool:
    """Whether a listed process of ``detonation`` is outside the sample's tree there; never
    where the listing names no process of the sample."""
    return _placer(report).outside({"pids": [pid], "task": task}, detonation)


def only_indicators_kwargs(report: Any, kind: str, value: str) -> dict[str, str]:
    """:func:`sandbox_host_kwargs` of a value signatures' indicators alone refuse, else empty.

    Such a value has no row of the sandbox's: a row another source gave it is
    asked this as well.
    """
    if kind not in HOST_KINDS:
        return {}
    if (kind, _value_key(kind, value)) not in _host_records(report).only_indicators:
        return {}
    return sandbox_host_kwargs(report, kind, value)


# Whose traffic a name, a URL or an address is where the sandbox names the
# process that made it and that process is of another lineage than the
# sample's (``reporting.models.TrafficMakers``): one rule for the three kinds.
MADE_BY = "the sandbox report says it was made by {whose}"
MADE_BY_WHOM: dict[str, str] = {
    "outside": "a process outside the sample's process tree",
    "launcher": "the launcher's process",
    "unlisted": "a process the report does not list",
    "disputed": "a process whose lineage the report's two facts dispute",
    "launcher_unsettled": (
        "a script host naming the launcher, whose attribution is not established"
    ),
}
# The same kinds where the sentence speaks of more than one process.
MADE_BY_SEVERAL: dict[str, str] = {
    "outside": "processes outside the sample's process tree",
    "launcher": "the launcher's processes",
    "unlisted": "processes the report does not list",
    "disputed": "processes whose lineage the report's two facts dispute",
    "launcher_unsettled": (
        "script hosts naming the launcher, whose attribution is not established"
    ),
}


def _made_by_whom(kind: str, processes: int) -> str:
    """The words for ``processes`` processes of one ``kind`` (:data:`MADE_BY_WHOM`)."""
    return (MADE_BY_SEVERAL if processes > 1 else MADE_BY_WHOM)[kind]


# Beside a name whose addresses more processes reached than it names
# (``TrafficMakers.more``).
MADE_BY_MORE = "; and by further processes each address it resolved to names"


def made_by_reason(makers: Any, word: Callable[[str], str] = str) -> str:
    """Why traffic is not the sample's, by whose it is (``TrafficMakers``); ``""`` for none.

    ``word`` writes each process name the sandbox wrote.
    """
    parts = []
    for kind in MADE_BY_WHOM:
        named = [str(p) for p in (_field(makers, kind) or []) if str(p)]
        if named:
            parts.append(f"{_made_by_whom(kind, len(named))} ({', '.join(map(word, named))})")
    if not parts:
        return ""
    more = MADE_BY_MORE if _field(makers, "more") else ""
    return MADE_BY.format(whose="; and by ".join(parts)) + more


# A name's traffic, said by the kinds of record the publish rule counted, each
# with the processes it names (``TrafficMakers.sources``): never one list of
# processes over several kinds of record. No "," or ";" outside brackets, so a
# reader of the clause after a value reads it whole.
NAME_COUNTED = "the publish rule counted {sources}"
NAME_SOURCE = "{what} as made by {whose}"
NAME_REQUESTS = "its requests"
NAME_LOOKUPS = "its lookups that state their process"
NAME_FLOWS_TO_ONE = "the flows to {address} (an address it resolved to)"
NAME_FLOWS_TO_SEVERAL = "the flows to {count} addresses it resolved to ({addresses})"
# In brackets after the makers it follows, so the next source's makers never
# read as this tail's.
NAME_MORE = " (and by further processes)"
# Beside the flows to addresses each of which names more processes in its own row.
NAME_FLOWS_MORE = " (and by further processes each such address's own row names)"


def name_made_by_reason(makers: Any, word: Callable[[str], str] = str) -> str:
    """Why a name's traffic is not the sample's, each counted kind of record with its makers.

    Its requests, its lookups that state their process, and the flows to the
    addresses it resolved to (:class:`~malspark.reporting.models.MakerSource`),
    each with the processes those records name. A name whose tally kept no
    sources (a report stored before they were kept) is said as any traffic is
    (:func:`made_by_reason`). ``""`` for none.
    """
    sources = [one for one in _field(makers, "sources") or [] if _field(one, "source")]
    if not sources:
        return made_by_reason(makers, word)
    said: list[str] = []
    for one in sources:
        parts = []
        for kind in MADE_BY_WHOM:
            named = [str(p) for p in (_field(one, kind) or []) if str(p)]
            if named:
                parts.append(f"{_made_by_whom(kind, len(named))} ({', '.join(map(word, named))})")
        if not parts:
            continue
        kind = _field(one, "source")
        addresses = [str(a) for a in _field(one, "addresses") or [] if str(a)]
        if kind == "requests":
            what = NAME_REQUESTS
        elif kind == "lookups":
            what = NAME_LOOKUPS
        elif len(addresses) == 1:
            what = NAME_FLOWS_TO_ONE.format(address=word(addresses[0]))
        elif addresses:
            what = NAME_FLOWS_TO_SEVERAL.format(
                count=len(addresses), addresses=", ".join(map(word, addresses))
            )
        else:
            continue
        more = ""
        if _field(one, "more"):
            more = NAME_FLOWS_MORE if kind == "flows" else NAME_MORE
        said.append(NAME_SOURCE.format(what=what, whose=" and by ".join(parts)) + more)
    if not said:
        return made_by_reason(makers, word)
    return NAME_COUNTED.format(sources=" and ".join(said))


BENIGN_NAME_RESOLVED = "a well-known benign name the sandbox's guest resolved"
# And of a URL on one that no record places in the sample's process tree.
BENIGN_NAME_REQUESTED = (
    "a request to a well-known benign name, which the sandbox's guest makes by itself"
)


def _of_its_category(reason: str, host: str) -> str:
    """``reason`` with the kind of background host the name is, where the data file declares it."""
    category = background_name_category(host)
    return f"{reason} ({category})" if category else reason


TENANT_NAME_RESOLVED = (
    "a tenant's name on shared hosting the sandbox's guest resolved, which no flow of the "
    "sample's process tree reached"
)
CAPTURE_TLS_NAME = (
    "a TLS name only the capture recorded, which does not say which process made the connection"
)
# What the rule says of a process the two lineage facts disagree about.
# ``{sandbox}`` is the name the marking sandbox's report format declares
# (``NetworkIP.marked_by``).
MARKED_ONLY_PROCESS_TEMPLATE = (
    "which {sandbox} marks as the sample's but which runs none of the submitted file's names "
    "and descends from none of its processes"
)
FILE_ONLY_PROCESS_TEMPLATE = (
    "which runs the submitted file or descends from a process that does, but which {sandbox} "
    "does not mark as the sample's"
)
# The sentences for a row stored before its marker's name was recorded.
MARKED_ONLY_PROCESS = MARKED_ONLY_PROCESS_TEMPLATE.format(sandbox=LINEAGE_STORED_MARKED_BY)
FILE_ONLY_PROCESS = FILE_ONLY_PROCESS_TEMPLATE.format(sandbox=LINEAGE_STORED_MARKED_BY)


def disputed_flow_reason(
    marked_only: list[str],
    file_only: list[str],
    marked_by: str | None = None,
    reading: Any = None,
    word: Callable[[str], str] = str,
    *,
    clause: bool = True,
    names: bool = True,
) -> str:
    """Why a row the lineage facts disagree about is not the sample's, both facts said.

    ``marked_by`` names the sandbox whose mark the first fact is, as its report
    format declares it; a row stored without it names the one sandbox whose
    mark such a row could be. ``reading`` is what the rule read in the flow
    rows to the address (``NetworkIP.flow_reading``): with it, the flows the
    disputed processes made are counted from it, and the other flows to the
    address are said as :func:`unplaced_flow_reason` says them; without it
    (a row read from a report stored before the reading), the rule counted
    flows to it as made by the processes named, with no count of flows and no
    word of the other flows to it. ``clause``
    false leaves the other flows unsaid; ``names`` false says the disputed
    processes by their kind and no list of processes.
    """
    sandbox = str(marked_by or "").strip() or LINEAGE_STORED_MARKED_BY
    parts = []
    if marked_only:
        parts.append(
            f"{', '.join(marked_only)}, {MARKED_ONLY_PROCESS_TEMPLATE.format(sandbox=sandbox)}"
        )
    if file_only:
        parts.append(
            f"{', '.join(file_only)}, {FILE_ONLY_PROCESS_TEMPLATE.format(sandbox=sandbox)}"
        )
    whose = (
        "; and by ".join(parts)
        if names
        else _made_by_whom("disputed", len(marked_only) + len(file_only))
    )
    if reading is None:
        return FLOW_RULE + FLOW_COUNTED_SOME.format(whose=whose)
    processes = list(_field(reading, "processes") or [])
    disputed = [p for p in processes if _field(p, "kind") == "disputed"]
    flows = (
        _flows_word(sum(_flows_of(p) for p in disputed), _counted(disputed))
        if disputed
        else _flows_word(len(marked_only) + len(file_only), True)
    )
    said = FLOW_RULE + _part_read(reading) + FLOW_MADE_BY.format(flows=flows, whose=whose)
    if not clause:
        return said
    rest = _reading_clauses(
        [p for p in processes if _field(p, "kind") != "disputed"],
        reading,
        processes,
        word,
        other=True,
        names=names,
    )
    return f"{said}, and {' and '.join(rest)}" if rest else said


def unplaced_flow_reason(row: Any, word: Callable[[str], str] = str, *, names: bool = True) -> str:
    """Why the rule placed no flow to a sandbox address row in the sample's tree, by what it read.

    From the row's ``flow_reading``: no flow row to it; flow rows from which
    it read no process id; the processes it found the flows made by, under
    each kind (:data:`MADE_BY_WHOM`); the processes the other flows name by
    id that it did not place; and the flows of which it read no id. Each
    process by its image (written by ``word``), each number under the field
    the row holds it under, the task where the flows name more than one, the
    detonation where the platform's reading names more than the job's own;
    ``names`` false leaves every list of processes out. A row with no reading
    (one read from a report stored before it was recorded) is said by the
    decision alone (:data:`FLOW_NOT_PLACED`). A reading of no flow row says
    the view it read (:func:`_no_flow_row`).
    """
    reading = _field(row, "flow_reading")
    if reading is None:
        return FLOW_NOT_PLACED
    processes = list(_field(reading, "processes") or [])
    unnamed = int(_field(reading, "unnamed") or 0)
    lead = FLOW_RULE + _part_read(reading)
    if not processes and not unnamed:
        return _no_flow_row(reading, lead)
    if not processes:
        if not _unnamed_counted(reading):
            return lead + FLOW_NO_ID.format(flows=FLOW_NO_ID_UNCOUNTED)
        return lead + FLOW_NO_ID.format(flows=f"the {_flows_noun(unnamed)}")
    clauses = _reading_clauses(processes, reading, processes, word, other=False, names=names)
    return lead + " and ".join(clauses)


def _no_flow_row(reading: Any, lead: str) -> str:
    """The rule's sentence on an address it read no flow row to, each half from the reading.

    The view by the views the reading records it read (``views_read``): none
    (:data:`FLOW_NO_VIEW`), one detonation's or several detonations'
    (:data:`FLOW_VIEW_READ`), or the views it read as a part, which ``lead``
    names; a reading that records no count of views read (one recorded
    before it was) names no view beyond ``lead``. Beside it, where the
    reading records a conversation of the capture with the address
    (``capture_conversation``), :data:`FLOW_CAPTURED`.
    """
    read = _field(reading, "views_read")
    if read is not None and not read:
        said = FLOW_RULE + FLOW_NO_VIEW
    elif read and lead == FLOW_RULE:
        said = lead + FLOW_VIEW_READ.format(views="view" if read == 1 else "views") + FLOW_NO_ROW
    else:
        said = lead + FLOW_NO_ROW
    return said + FLOW_CAPTURED if _field(reading, "capture_conversation") else said


def _reading_clauses(
    said: list[Any],
    reading: Any,
    every: list[Any],
    word: Callable[[str], str],
    *,
    other: bool,
    names: bool = True,
) -> list[str]:
    """The made-by clause, the not-placed clause and the no-id clause of ``said`` processes.

    ``reading`` gives the rows of which the rule read no id; ``every`` is each
    process of the reading, which decides whether tasks and detonations are
    named; ``other`` that the clauses follow flows already said, so the
    not-placed processes are the other flows'. ``names`` false leaves out
    each list of processes.
    """
    unnamed = int(_field(reading, "unnamed") or 0)
    placed = [p for p in said if _field(p, "kind") in MADE_BY_WHOM]
    unplaced = [p for p in said if _field(p, "kind") not in MADE_BY_WHOM]
    clauses = []
    if placed:
        kinds = []
        for kind in MADE_BY_WHOM:
            held = [p for p in placed if _field(p, "kind") == kind]
            whose = _made_by_whom(kind, len(held))
            listed = [n for n in (_flow_process(p, every, word) for p in held) if n]
            if listed and names:
                kinds.append(FLOW_LISTED.format(said=whose, processes=" and ".join(listed)))
            elif held:
                # Rows the rule placed under the kind that name no process.
                kinds.append(whose)
        clauses.append(
            FLOW_MADE_BY.format(
                flows=_flows_word(sum(_flows_of(p) for p in placed), _counted(placed)),
                whose=" and by ".join(kinds),
            )
        )
    if unplaced:
        flows = sum(_flows_of(p) for p in unplaced)
        if not _counted(unplaced):
            whose, one = f"the {FLOW_ROWS_UNCOUNTED}", False
            if other or placed:
                whose = f"the other {FLOW_ROWS_UNCOUNTED}"
        elif other or placed:
            whose, one = ("the other flow" if flows == 1 else "the other flows"), flows == 1
        else:
            whose, one = ("a flow" if flows == 1 else "the flows"), flows == 1
        clause = FLOW_UNPLACED.format(
            processes="processes" if len(unplaced) > 1 else "process",
            flows=whose,
            name="names" if one else "name",
        )
        if names:
            clause = FLOW_LISTED.format(
                said=clause,
                processes=" and ".join(_flow_process(p, every, word) for p in unplaced),
            )
        clauses.append(clause)
    if unnamed:
        if not _unnamed_counted(reading):
            clauses.append(FLOW_OTHER_NO_ID_UNCOUNTED)
        else:
            clauses.append(FLOW_OTHER_NO_ID.format(flows=_flows_noun(unnamed)))
    return clauses


def _counted(processes: list[Any]) -> bool:
    """Whether every process's ``flows`` is a count of its flows (``FlowProcess.counted``)."""
    return all(_field(p, "counted") is not False for p in processes)


def _unnamed_counted(reading: Any) -> bool:
    """Whether the reading's ``unnamed`` is a count of flows (``FlowReading.unnamed_counted``)."""
    return _field(reading, "unnamed_counted") is not False


def _flows_of(process: Any) -> int:
    try:
        return max(1, int(_field(process, "flows") or 1))
    except (TypeError, ValueError):
        return 1


def _flows_word(flows: int, counted: bool = True) -> str:
    """``a flow`` for one flow, ``flows`` for more, ``flow rows`` for no count: none is printed."""
    if not counted:
        return FLOW_ROWS_UNCOUNTED
    return "a flow" if flows == 1 else "flows"


def _flows_noun(flows: int) -> str:
    return "flow" if flows == 1 else "flows"


def _flow_process(process: Any, every: list[Any], word: Callable[[str], str]) -> str:
    """One process as the flow rows name it: image, each number by its field, task, detonation."""
    from malspark.reporting.ledger_projection import FIRST_DETONATION

    said = [f"{name} {number}" for name, number in _field(process, "ids") or []]
    image = str(_field(process, "image") or "")
    if image:
        said.insert(0, word(image))
    text = " ".join(said)
    tasks = {str(_field(p, "task") or "") for p in every if _field(p, "ids")}
    task = str(_field(process, "task") or "")
    if task and len(tasks) > 1:
        text += f" of task {word(task)}"
    detonations = {str(_field(p, "detonation") or "") for p in every} - {""}
    detonation = str(_field(process, "detonation") or "")
    if detonation and (len(detonations) > 1 or detonations - {FIRST_DETONATION}):
        text += f" in detonation {word(detonation)}"
    return text


def _part_read(reading: Any) -> str:
    """``read only part of … and `` / ``read … as a part and `` for the views read as a part."""
    views = list(_field(reading, "part_views") or [])
    said = ""
    for cut, form in ((False, FLOW_PART_READ), (True, FLOW_READ_AS_PART)):
        held = [v for v in views if bool(_field(v, "cut")) is cut]
        if held:
            said += form.format(views=_views_named(held))
    return said


def _views_named(views: list[Any]) -> str:
    named = list(dict.fromkeys(str(_field(v, "detonation") or "") for v in views))
    if named == [""]:
        return "the network view"
    if "" in named:
        return "the network views"
    if len(named) == 1:
        return f"detonation {named[0]}'s network view"
    return f"the network views of detonations {' and '.join(named)}"


def _a_tree_flow_reaches(report: Any, row: Any) -> bool:
    """Whether a flow of the sample's process tree reached an address ``row`` resolved to."""
    index = _network_index(report)
    for address in _field(row, "resolved_ips") or []:
        flow = index.get(("ip", _value_key("ip", str(address))))
        if flow is not None and _field(flow, "sample_process_tree") is True:
            return True
    return False


def sandbox_row_kwargs(report: Any, kind: str, value: str, *, what: str = "it") -> dict[str, str]:
    """``unattributed``, ``kept_by``, ``listed_by`` and ``mentioned_by`` for one value's row.

    Asked of the report's network block. An address the sandbox saw is the
    sample's own observation when a flow to it came from the sample's process
    tree; one no flow of the tree reached — the report attributes its flows
    elsewhere, or says nothing about which process made them — is the guest's
    traffic, and so is a well-known benign name a DNS lookup asked for (Windows
    resolves through its DNS service, never through the sample's tree, so a
    name is judged by what it is) and a URL on one that no record places in
    the sample's tree, each named with its category, and so is a tenant's name on shared hosting
    the guest resolved and no flow of the tree reached through an address it
    resolved to. Either is published only when the judge's
    indicator kept it; an analyst's artifact listing it is named in the
    reason and publishes nothing. The AS fact is stated in the reason. A row
    only an analyst's artifact created carries who listed it and whether the
    judge kept it. Rows are found through one index per report, so a table of
    any size is read once.
    """
    network = _field(report, "network")
    if network is None or kind not in ("ip", "domain", "url"):
        return {}
    key = _value_key(kind, value)
    row = _network_index(report).get((kind, key))
    if row is not None and listed_only_by_an_analyst(kind, _field(row, "source")):
        return _listing_kwargs(report, kind, key, row)
    if row is not None and _field(row, "source") == "strings" and _field(row, "kept_by"):
        # A value a tool read and an analyst listed: the tool's source
        # decides, and the reason names the answer that holds it.
        return _listing_kwargs(report, kind, key, row)
    if kind == "url":
        # A sandbox URL whose host is an address takes that address's facts,
        # where no record of the request names a process.
        host = url_address(value)
        if _field(row, "source") == "sandbox" and host and not names_its_process(row):
            # Whose keep it is: the judge's URL itself, answered about its
            # host, or the judge's indicator on the address the URL stands on.
            own = ("url", _value_key("url", value)) in _judge_index(report)
            said = dict(
                sandbox_row_kwargs(report, "ip", host, what="it" if own else f"its address {host}")
            )
            kept = [by for by in str(said.get("kept_by") or "").split(", ") if by]
            if JUDGE_KEPT_WHEN_TOLD in kept:
                if own:
                    said["kept_by"] = ", ".join(
                        JUDGE_KEPT_WHEN_TOLD_OF_ITS_HOST if by == JUDGE_KEPT_WHEN_TOLD else by
                        for by in kept
                    )
                else:
                    said["kept_address"] = host
            return said
        if row is None or _field(row, "source") != "sandbox":
            return {}
        why = url_made_by_reason(_field(row, "made_by")) or unplaced_traffic_reason(row, "url")
        if _field(row, "sample_process_tree") is True:
            return {}
        if not why:
            # No record places the request: its host says whose it is, as a
            # resolved name's does. Only a declared background host: a cloud's
            # or a CDN's endpoint serves what a customer put there.
            host = url_host(value)
            if not background_host_category(host):
                return {}
            why = _of_its_category(BENIGN_NAME_REQUESTED, host)
    elif kind == "ip":
        if row is None or _field(row, "source") != "sandbox":
            return {}
        if _field(row, "sample_process_tree") is True:
            # The sample's own observation: who listed it is stated, and the
            # sandbox rule decides.
            return kept_kwargs(report, kind, key, row)
        why = address_flow_reason(row)
        if _field(row, "asn"):
            why += f"; AS {_field(row, 'asn')}"
    else:
        if row is None or _field(row, "source") != "sandbox":
            return {}
        made = name_made_by_reason(_field(row, "made_by")) or unplaced_traffic_reason(row, "domain")
        if made and _field(row, "sample_process_tree") is not True:
            why = made
        elif _field(row, "capture_only"):
            why = CAPTURE_TLS_NAME
        elif is_well_known_benign_host(key):
            why = _of_its_category(BENIGN_NAME_RESOLVED, key)
        elif is_shared_hosting_tenant(key) and not _a_tree_flow_reaches(report, row):
            # The guest's DNS lookup of a tenant's name is no evidence of the
            # name's own: the sample's tree reaching it is.
            why = TENANT_NAME_RESOLVED
        else:
            return {}
    return _the_judge_s_keep(
        report, kind, key, {"unattributed": why, **kept_kwargs(report, kind, key, row)}, what=what
    )


def address_flow_reason(row: Any, word: Callable[[str], str] = str) -> str:
    """Why no flow of the sample's process tree is recorded to a sandbox address row, by its facts.

    The one sentence of what the sandbox's records say of the process behind
    an address none of whose flows the tree made: the processes outside the
    tree it names, the processes its two lineage facts dispute, those the
    report does not list, a script host naming the launcher, or what the
    publish rule read in the flow rows to it (:func:`unplaced_flow_reason`).
    The AS fact is the caller's. ``word`` writes each process and sandbox
    name (the IOC table's context cell, ``builder._process_tree_words``,
    states this same sentence).
    """
    return _address_flow(row, word)[1]


def address_flow_words(row: Any) -> tuple[str, str]:
    """:func:`address_flow_reason` in two passes: without any list of processes, and whole.

    The first is the sentence with no list of processes: a row the rule puts
    on another lineage (outside the tree, unlisted, naming the launcher,
    disputed) by the kind of process alone, a disputed row without its clause
    on the other flows; ``""`` where the sentence is what the rule read of the
    processes the flow rows name; the whole sentence otherwise. The second is
    the whole sentence. A reader with little room words every value's first
    part before any value's list (``pipeline.triage_pack._pcap``).
    """
    decided, whole = _address_flow(row)
    if decided or _field(row, "sample_process_tree") is False:
        return _address_flow(row, names=False, clause=False)[1], whole
    reading = _field(row, "flow_reading")
    if reading is not None and _field(reading, "processes"):
        return "", whole
    return whole, whole


def _address_flow(
    row: Any, word: Callable[[str], str] = str, *, names: bool = True, clause: bool = True
) -> tuple[str, str]:
    """:func:`address_flow_reason`'s decision, as the ``MADE_BY_WHOM`` kind it names, and sentence.

    The kind is ``""`` where the sentence names no process of
    :data:`MADE_BY_WHOM`'s (no flow placed under a kind, or outside the
    tree). ``names`` false leaves out every list of processes; ``clause``
    false the disputed sentence's clause on the other flows.
    """
    decided = ""
    # The process the report says made the flows, by name: the reason a
    # reader can check against the process table.
    made_by = [str(p) for p in (_field(row, "outside_processes") or []) if str(p)]
    why = (
        _address_made_by(row, "outside", made_by, word, listed=names)
        if _field(row, "sample_process_tree") is False
        else unplaced_flow_reason(row, word, names=names)
    )
    marked_only = [str(p) for p in (_field(row, "marked_only_processes") or []) if str(p)]
    file_only = [str(p) for p in (_field(row, "file_only_processes") or []) if str(p)]
    if _field(row, "sample_process_tree") is None and (marked_only or file_only):
        marked_by = _field(row, "marked_by")
        sandbox = word(marked_by.strip()) if marked_by and marked_by.strip() else marked_by
        decided, why = (
            "disputed",
            disputed_flow_reason(
                [word(name) for name in marked_only],
                [word(name) for name in file_only],
                sandbox,
                _field(row, "flow_reading"),
                word,
                clause=clause,
                names=names,
            ),
        )
    unlisted = [str(p) for p in (_field(row, "unlisted_processes") or []) if str(p)]
    if _field(row, "sample_process_tree") is None and unlisted and not (marked_only or file_only):
        decided, why = "unlisted", _address_made_by(row, "unlisted", unlisted, word, listed=names)
    # The report names the process: a script host naming the launcher
    # whose attribution it does not establish. The decision is the
    # unattributed one; the reason names the host.
    unsettled = [str(p) for p in (_field(row, "launcher_unsettled_processes") or []) if str(p)]
    if (
        _field(row, "sample_process_tree") is None
        and unsettled
        and not (marked_only or file_only or unlisted)
    ):
        decided, why = (
            "launcher_unsettled",
            _address_made_by(row, "launcher_unsettled", unsettled, word, listed=names),
        )
    return decided, why


def _address_made_by(
    row: Any, kind: str, names: list[str], word: Callable[[str], str], *, listed: bool = True
) -> str:
    """Why an address whose flows the rule put on one other lineage is not the sample's.

    In the words of the rule's other address sentences: the flows it found
    made by the ``kind`` of process (:data:`MADE_BY_WHOM`), with the processes
    the row names (``names``, each written by ``word``; left out where
    ``listed`` is false). The flows are counted from the row's reading
    (``NetworkIP.flow_reading``); a row with none says the rule counted its
    flows as made by them, with no count of flows.
    """
    reading = _field(row, "flow_reading")
    whose = _made_by_whom(kind, len(names))
    if names and listed:
        whose = FLOW_LISTED.format(said=whose, processes=", ".join(map(word, names)))
    if reading is None:
        return FLOW_RULE + FLOW_COUNTED.format(whose=whose)
    held = [p for p in _field(reading, "processes") or [] if _field(p, "kind") == kind]
    flows = (
        _flows_word(sum(_flows_of(p) for p in held), _counted(held))
        if held
        else _flows_word(max(1, len(names)), True)
    )
    return FLOW_RULE + _part_read(reading) + FLOW_MADE_BY.format(flows=flows, whose=whose)


# Why a sandbox URL or name row is not the sample's where parts of a network
# view name processes for its traffic that the rule did not place
# (``NetworkURL.unplaced``, :func:`unplaced_traffic_reason`): the address
# sentence's words (:data:`FLOW_PART_READ`, :data:`FLOW_UNPLACED`), a URL's
# requests or a name's traffic records in place of the flows to an address.
TRAFFIC_REQUESTS = "requests"
TRAFFIC_RECORDS = "traffic records"
TRAFFIC_COUNTED_SOME = "counted {records} to it as made by {whose}"
# Beside the processes not placed where the records name more than are kept.
TRAFFIC_MORE = " (and further processes the records name)"


def unplaced_traffic_reason(row: Any, kind: str, word: Callable[[str], str] = str) -> str:
    """Why a sandbox URL or name row is unattributed where parts of a view name its processes.

    What the publish rule read and what the reading gave, in the address
    rule's words (:func:`unplaced_flow_reason`): the views it read only part
    of, the processes of another lineage the value's other records name
    (``placed``), and the processes the records in those parts name, which it
    did not place. ``kind`` ``"url"`` says the requests to it, a name its
    traffic records (its requests, its lookups that state their process and
    the flows to the addresses it resolved to). ``""`` for a row the sample's
    tree made or one with no such processes.
    """
    from types import SimpleNamespace

    unplaced = _field(row, "unplaced")
    if unplaced is None or _field(row, "sample_process_tree") is True:
        return ""
    processes = [str(p) for p in _field(unplaced, "processes") or [] if str(p)]
    if not processes:
        return ""
    records = TRAFFIC_REQUESTS if kind == "url" else TRAFFIC_RECORDS
    views = [{"detonation": str(view)} for view in _field(unplaced, "views") or []]
    clauses = []
    placed = _field(unplaced, "placed")
    parts = []
    for made in MADE_BY_WHOM:
        named = [str(p) for p in (_field(placed, made) or []) if str(p)]
        if named:
            whose = _made_by_whom(made, len(named))
            parts.append(FLOW_LISTED.format(said=whose, processes=", ".join(map(word, named))))
    if parts:
        clauses.append(TRAFFIC_COUNTED_SOME.format(records=records, whose=" and by ".join(parts)))
    clause = FLOW_UNPLACED.format(
        processes="processes" if len(processes) > 1 else "process",
        flows=f"the other {records}" if parts else f"the {records}",
        name="name",
    )
    clause = FLOW_LISTED.format(said=clause, processes=" and ".join(map(word, processes)))
    more = TRAFFIC_MORE if _field(unplaced, "more") else ""
    lead = FLOW_RULE + _part_read(SimpleNamespace(part_views=views))
    return lead + " and ".join(clauses + [clause]) + more


def _request_makers(
    makers: Any, word: Callable[[str], str] = str, *, by: str = " and by ", more: str = NAME_MORE
) -> str:
    """The processes of another lineage a request's records name, by kind; ``""`` for none.

    ``by`` joins the kinds and ``more`` says there are further ones, in the
    grammar of the sentence or the cell they stand in.
    """
    parts = []
    for kind in MADE_BY_WHOM:
        named = [str(p) for p in (_field(makers, kind) or []) if str(p)]
        if named:
            parts.append(f"{_made_by_whom(kind, len(named))} ({', '.join(map(word, named))})")
    if not parts:
        return ""
    return by.join(parts) + (more if _field(makers, "more") else "")


def url_made_by_reason(makers: Any, word: Callable[[str], str] = str) -> str:
    """Why a request URL's traffic is not the sample's: its requests, with the processes they name.

    Said as a name's requests are (:func:`name_made_by_reason`), one subject
    for a name and the URL on it; ``""`` where the records name none.
    """
    whose = _request_makers(makers, word)
    if not whose:
        return ""
    return NAME_COUNTED.format(sources=NAME_SOURCE.format(what=NAME_REQUESTS, whose=whose))


# Whose an observed request is, beside it where a report lists the requests
# (:func:`request_made_by`).
REQUEST_BY_THE_SAMPLE = "the sample's process tree"
# In the word the publish rule has for a process it cannot give to either side
# (``MADE_BY_WHOM``): the record may name one.
REQUEST_NOT_ESTABLISHED = "not established"
# Beside a request whose own records do not settle it: a fact of its address,
# which another process of the guest may have reached too.
REQUEST_ADDRESS_REACHED = "; the sample's process tree reached its address"
# Beside an open state whose records name a process (``NetworkIOCs.named_beside``).
REQUEST_NAMED_BESIDE = "; its records name {processes}, which does not settle whose it is"
# A cell lists the processes themselves, under a heading that says "Made by".
REQUEST_AND = " and "
REQUEST_MORE = " (and further processes)"
# A process only a part of a view names (``NetworkURL.unplaced``).
REQUEST_UNPLACED = "{processes} that could not be placed, as only part of {views} was read"


def request_made_by(report: Any, row: Any) -> tuple[bool | None, str]:
    """Whether an observed request (``NetworkURL``) is the sample's, and by whom it was made.

    A name's row (``NetworkDomain``) is read the same way, by its traffic's records.

    Read from the request's own records alone: ``True`` where one names a
    process of the sample's tree, ``False`` where each names a process and none
    is placed in that tree, with those processes, and ``None`` where the row
    states neither: a record of it names no process or one whose lineage it does
    not state, or the report was stored before the row kept it. That the
    sample's tree reached the address such a request went to is said beside it
    and answers nothing: the address's row does not say which process made this
    request.
    """
    own = _field(row, "sample_process_tree")
    if own is True:
        return True, REQUEST_BY_THE_SAMPLE
    by = _request_makers(
        _field(row, "made_by"), by=REQUEST_AND, more=REQUEST_MORE
    ) or _unplaced_makers(_field(row, "unplaced"))
    if by or own is False:
        return False, by or REQUEST_NOT_ESTABLISHED
    beside = _named_beside(report, row)
    host = url_address(_field(row, "url") or "")
    address = _network_index(report).get(("ip", _value_key("ip", host))) if host else None
    if _field(address, "source") == "sandbox" and _field(address, "sample_process_tree") is True:
        return None, REQUEST_NOT_ESTABLISHED + REQUEST_ADDRESS_REACHED + beside
    return None, REQUEST_NOT_ESTABLISHED + beside


def _named_beside(report: Any, row: Any) -> str:
    """The processes the records of an open state name, as its clause; ``""`` for none."""
    held = _field(_field(report, "network"), "named_beside") or {}
    left = held.get(str(_field(row, "url") or _field(row, "fqdn") or ""))
    named = [str(p) for p in _field(left, "processes") or [] if str(p)]
    if not named:
        return ""
    more = REQUEST_MORE if _field(left, "more") else ""
    return REQUEST_NAMED_BESIDE.format(processes=", ".join(named) + more)


def address_made_by(row: Any) -> str:
    """Whose the flows to an observed address (``NetworkIP``) are, as :func:`request_made_by` says.

    By the kind of process the publish rule's sentence on the address names
    (:func:`_address_flow`), with the processes the row lists for it.
    """
    if _field(row, "sample_process_tree") is True:
        return REQUEST_BY_THE_SAMPLE
    outside = _field(row, "sample_process_tree") is False
    kind = "outside" if outside else _address_flow(row, names=False)[0]
    if kind not in MADE_BY_WHOM or kind == "disputed":
        return REQUEST_NOT_ESTABLISHED
    named = [str(p) for p in _field(row, f"{kind}_processes") or [] if str(p)]
    whose = _made_by_whom(kind, len(named))
    return f"{whose} ({', '.join(named)})" if named else whose


def _unplaced_makers(unplaced: Any) -> str:
    """The processes parts of a view name for a request (``UnplacedTraffic``), ``""`` for none."""
    processes = [str(p) for p in _field(unplaced, "processes") or [] if str(p)]
    if not processes:
        return ""
    views = _views_named([{"detonation": view} for view in _field(unplaced, "views") or [""]])
    whose = REQUEST_UNPLACED.format(
        processes="processes" if len(processes) > 1 else "a process", views=views
    )
    said = f"{whose} ({', '.join(processes)})"
    placed = _request_makers(_field(unplaced, "placed"), by=REQUEST_AND, more=REQUEST_MORE)
    more = REQUEST_MORE if _field(unplaced, "more") else ""
    return REQUEST_AND.join(filter(None, (placed, said))) + more


def unlisted_reasons(network: Any) -> dict[tuple[str, str], str]:
    """``{(kind, key): sentence}``: each sandbox row the publish rule says an unlisted process made.

    The publish rule's own decision and words, for every row of a network
    block (``ledger_projection.network_from_ledger``) whose traffic it puts on
    a process the report does not list: an address by its reason
    (:func:`address_flow_reason`), a name or a URL by the processes its
    records name (``made_by``) where every one of them is such a process, and
    a URL whose host is an address (:func:`url_address`) and whose own records
    name no process by that address's row, as the rule's URL branch decides
    it. Keyed as the rule keys a value (``ledger_projection.value_key``);
    a row of the sample's tree, or of any other reason, is not in it.
    """
    out: dict[tuple[str, str], str] = {}
    if network is None:
        return out
    for kind, rows, named in (
        ("ip", _field(network, "ips"), "address"),
        ("domain", _field(network, "domains"), "fqdn"),
        ("url", _field(network, "urls"), "url"),
    ):
        for row in rows or []:
            key = _value_key(kind, _field(row, named))
            host = url_address(key) if kind == "url" else ""
            if host and _field(row, "source") == "sandbox" and not names_its_process(row):
                why = out.get(("ip", _value_key("ip", host)), "")
            else:
                why = unlisted_reason(kind, row)
            if why:
                out.setdefault((kind, key), why)
    return out


def names_its_process(row: Any) -> bool:
    """Whether a request's own records say whose it is, or name a process that was not placed."""
    return (
        _field(row, "sample_process_tree") is True
        or bool(url_made_by_reason(_field(row, "made_by")))
        or bool(unplaced_traffic_reason(row, "url"))
    )


def _on_an_unpublished_address(url: Any, source: Any) -> bool:
    """Whether a URL's host is an address the rule refuses as an address."""
    host = url_address(url)
    return bool(host) and not address_is_publishable(host, source)


# What the rule says of an address it takes for no indicator, private, reserved or a value
# that only reads as one. It speaks of the indicator list: the value itself stands in the report.
NO_INDICATOR_ADDRESS = "not an address this run publishes as an indicator"


def url_address(value: Any) -> str:
    """The address a URL's host is, as the publish rule's URL branch reads it; ``""`` for a name."""
    host = url_host(value).strip("[]")
    return host if _parses_as_an_address(host) else ""


def unlisted_reason(kind: str, row: Any) -> str:
    """The publish rule's sentence where it puts one sandbox row's traffic on an unlisted process.

    ``""`` for any other row. An address (``kind`` ``ip``) by its reason
    (:func:`address_flow_reason`); a name's or a request's row by the
    processes its records name (``made_by``), only where every one is such a
    process; a name's by each kind of record counted (:func:`name_made_by_reason`).
    """
    if _field(row, "source") != "sandbox" or _field(row, "sample_process_tree") is True:
        return ""
    if kind == "ip":
        decided, why = _address_flow(row)
        return why if decided == "unlisted" else ""
    made = _field(row, "made_by")
    others = [one for one in MADE_BY_WHOM if one != "unlisted"]
    if (
        _field(row, "sample_process_tree") is False
        and _field(made, "unlisted")
        and not any(_field(made, other) for other in others)
    ):
        return name_made_by_reason(made) if kind == "domain" else url_made_by_reason(made)
    return ""


def _parses_as_an_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _value_key(kind: str, value: Any) -> str:
    """One spelling of a value for lookups (``ledger_projection.value_key``)."""
    from malspark.reporting.ledger_projection import value_key

    return value_key(kind, value)


def kept_kwargs(report: Any, kind: str, key: str, row: Any = None) -> dict[str, str]:
    """``kept_by``, ``listed_by`` and ``mentioned_by`` for one value.

    ``kept_by`` is the judge's indicator naming the value, the one keeping the
    rule reads; ``listed_by`` the analysts' artifacts that list it, and
    ``mentioned_by`` the claims that only mention it, both stated and neither
    read as keeping it.
    """
    listed = [str(by) for by in (_field(row, "kept_by") or [])] if row is not None else []
    kept: list[str] = []
    if (kind, key) in _judge_index(report):
        kept.append("the judge's indicator")
    elif (kind, key) in _judge_url_hosts(report) and host_rides_a_url(key):
        # A well-known host a URL carries is kept only as itself (a CDN's
        # name is not the sample's C2 because a URL on it was), and so is a
        # tenant's name on shared hosting, which needs evidence of its own.
        kept.append("the judge's URL indicator")
    mentioned = [str(by) for by in (_field(row, "mentioned_by") or [])] if row is not None else []
    return {
        "kept_by": ", ".join(dict.fromkeys(kept)),
        "listed_by": ", ".join(dict.fromkeys(listed)),
        "mentioned_by": ", ".join(dict.fromkeys(mentioned)),
    }


# One reading of a report's lookups at a time. The IOC table, the export and
# the feed each ask the publish rule once per row, and every answer used to
# rescan the network block and recompute every published URL's host — which
# made a table of a few hundred rows take seconds. Inside ``one_reading`` each
# lookup is built once per report; outside it, each is built per call.
_READING: ContextVar[dict[str, Any] | None] = ContextVar("malspark_stix_reading", default=None)


@contextmanager
def one_reading(report: Any) -> Iterator[None]:
    """Hold the report's lookups for the duration of one table, export or feed.

    A reading already held for the same report is kept: the export reads the
    IOC table for its reasons inside its own reading, and builds nothing twice.
    """
    current = _READING.get()
    if current is not None and current.get("report") == id(report):
        yield
        return
    token = _READING.set({"report": id(report)})
    try:
        yield
    finally:
        _READING.reset(token)


def _memo(report: Any, name: str, build: Any) -> Any:
    reading = _READING.get()
    if reading is None or reading.get("report") != id(report):
        return build()
    if name not in reading:
        reading[name] = build()
    return reading[name]


def _network_index(report: Any) -> dict[tuple[str, str], Any]:
    """``{(kind, key): row}`` for the report's network block, first row of each value."""

    def _build() -> dict[tuple[str, str], Any]:
        network = _field(report, "network")
        out: dict[tuple[str, str], Any] = {}
        if network is None:
            return out
        for row in _field(network, "ips") or []:
            out.setdefault(("ip", _value_key("ip", _field(row, "address"))), row)
        for row in _field(network, "domains") or []:
            out.setdefault(("domain", _value_key("domain", _field(row, "fqdn"))), row)
        for row in _field(network, "urls") or []:
            out.setdefault(("url", _value_key("url", _field(row, "url"))), row)
        return out

    return _memo(report, "network_index", _build)  # type: ignore[no-any-return]


def _judge_index(report: Any) -> frozenset[tuple[str, str]]:
    """The ``(kind, key)`` of every value the judge's indicators name."""

    def _build() -> frozenset[tuple[str, str]]:
        return frozenset(
            (
                str(_field(item, "kind") or ""),
                _value_key(str(_field(item, "kind") or ""), _field(item, "value")),
            )
            for item in _judge_items(report)
        )

    return _memo(report, "judge_index", _build)  # type: ignore[no-any-return]


def _judge_items(report: Any) -> list[Any]:
    """The judge's indicator values, each registry one under the kind the sandbox recorded it as.

    A judge writes a value of a key as one path (``...\\Run\\Updater``), which
    a pattern on the key alone reads as a key: where the run records a value at
    that path (:func:`registry_places`), the judge names that value.
    """

    def _build() -> list[Any]:
        items = list(_field(report, "judge_indicators") or [])
        if not any(str(_field(item, "kind") or "") == "registry" for item in items):
            return items
        return [
            _under_the_kind(item, kind_as_recorded(report, "registry", _field(item, "value")))
            if str(_field(item, "kind") or "") == "registry"
            else item
            for item in items
        ]

    return _memo(report, "judge_items", _build)  # type: ignore[no-any-return]


def _under_the_kind(item: Any, kind: str) -> Any:
    if _field(item, "kind") == kind:
        return item
    if isinstance(item, Mapping):
        return {**item, "kind": kind}
    if hasattr(item, "model_copy"):
        return item.model_copy(update={"kind": kind})
    from types import SimpleNamespace

    return SimpleNamespace(**{**vars(item), "kind": kind})


@dataclass(frozen=True)
class RegistryPlace:
    """What the run records at one registry path: a key, or a value with where its name begins."""

    kind: str
    key: str
    name: str
    path: str


def registry_places(report: Any) -> dict[str, RegistryPlace]:
    """``{value key of a path: what stands there}`` for each registry path the sandbox recorded.

    A path is a value wherever a record names it as one, a value's name beside
    its key (``dedupe.registry_record``), unless a record of a key being
    created or changed names the same path and no value. A read names no
    value, so it makes no key of a value's path, and a persistence mechanism
    without a value's name stands for a key only where no value is recorded.
    """

    def _build() -> dict[str, RegistryPlace]:
        places: dict[str, RegistryPlace] = {}

        def _put(kind: str, at: Any, name: Any, *, over: bool = False) -> None:
            key, called, path = registry_record(at, name)
            folded = _value_key("registry", path)
            if folded and (over or folded not in places):
                places[folded] = RegistryPlace(kind, key, called, path)

        mods = list(_field(_field(report, "dynamic"), "registry_mods") or [])
        runs = [
            mech
            for mech in _field(report, "persistence") or []
            if _field(mech, "kind") == "registry_run"
        ]
        for record, at in [*((mod, "key") for mod in mods), *((run, "target") for run in runs)]:
            if _field(record, "value_name"):
                _put("registry_value", _field(record, at), _field(record, "value_name"))
        for mod in mods:
            if _field(mod, "operation") in ("create", "modify") and not _field(mod, "value_name"):
                _put("registry", _field(mod, "key"), "", over=True)
        for run in runs:
            if not _field(run, "value_name"):
                _put("registry", _field(run, "target"), "")
        return places

    return _memo(report, "registry_places", _build)  # type: ignore[no-any-return]


def _recorded_value(report: Any, path: Any) -> RegistryPlace | None:
    """The registry value the sandbox recorded at ``path``, or ``None``."""
    place = registry_places(report).get(_value_key("registry", path))
    return place if place is not None and place.kind == "registry_value" else None


def kind_as_recorded(report: Any, kind: str, value: Any) -> str:
    """``registry_value`` for a registry path the sandbox recorded as a value, else ``kind``."""
    if kind != "registry" or _recorded_value(report, value) is None:
        return kind
    return "registry_value"


def judge_names_none_of(report: Any, kind: str, value: str) -> bool:
    """Whether the judge's indicators were read and none names the value.

    Read where the report holds a bundle (``stix_bundle_extended`` with an
    ``objects`` list: the judge's at build, the export once it is rendered)
    or keeps the judge's values (``judge_indicators``): the values of both,
    each under its key and as written lower-cased. With neither, nothing of
    the judge was read and nothing is said of it.
    """
    bundle = _field(report, "stix_bundle_extended")
    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    stored = _field(report, "judge_indicators") or []
    if not isinstance(objects, list) and not stored:
        return False

    def _build() -> frozenset[tuple[str, str]]:
        named = [
            (str(_field(item, "kind") or ""), str(_field(item, "value") or "")) for item in stored
        ]
        named += [(held.kind, held.value) for held in exported_indicator_values(bundle)]
        return frozenset(
            spelled
            for held_kind, held in named
            for spelled in (
                (held_kind, _value_key(held_kind, held)),
                (held_kind, held.strip().lower()),
            )
        )

    names: frozenset[tuple[str, str]] = _memo(report, "judge_names", _build)
    return (kind, _value_key(kind, value)) not in names and (
        kind,
        str(value or "").strip().lower(),
    ) not in names


def _judge_url_hosts(report: Any) -> frozenset[tuple[str, str]]:
    """The ``(kind, key)`` of the host — address or name — of every URL the judge kept.

    A URL the judge kept keeps its host: the address or the name in it is the
    infrastructure the judge pointed at.
    """

    def _build() -> frozenset[tuple[str, str]]:
        out: set[tuple[str, str]] = set()
        for item in _field(report, "judge_indicators") or []:
            if str(_field(item, "kind") or "") != "url":
                continue
            host = url_host(str(_field(item, "value") or ""))
            if not host:
                continue
            try:
                ipaddress.ip_address(host.strip("[]"))
            except ValueError:
                out.add(("domain", _value_key("domain", host)))
            else:
                out.add(("ip", _value_key("ip", host.strip("[]"))))
        return frozenset(out)

    return _memo(report, "judge_url_hosts", _build)  # type: ignore[no-any-return]


# What the rule writes for a value emulation recovered, before the entry id.
RECOVERED_BY_EMULATION = "recovered by emulation (decoded strings)"

# What the rule writes for an indicator a static decoder read out of text the
# sample keeps encoded in its own bytes, before the entry id: ``{tool}`` is the
# decoder's declared display name, else its tool name.
DECODED_FROM_THE_BYTES_TEMPLATE = "decoded from the file's own bytes ({tool})"
# As a record stored before decoders were read by their declaration states it.
DECODED_FROM_THE_BYTES = DECODED_FROM_THE_BYTES_TEMPLATE.format(
    tool=tool_kinds.stored_tool_of_kind("decoded_strings")
)

# Why a recovery record may not be the run's whole: ``{tools}`` names the
# entries' tools, by their display names.
EMULATOR_PARTIAL = "no {tools} entry listed every string it recovered"
DECODER_PARTIAL = "no {tools} entry listed every result it decoded"
SWEEP_PARTIAL = "no {tools} entry listed every plain string in the file"

# The string kinds that are text the sample hid, as an emulator names a row's
# scheme: a decoded string, a stack string, a tight string. A static string an
# emulator also lists is not. A row whose emulator declares no scheme is text
# it recovered.
_EMULATED_KINDS = frozenset({"decoded", "stack", "tight"})

# The kinds a recovery record reads (``CONSUMER_KINDS``), and the answer shape
# a tool of each kind gives where its declaration names no rows: its rows and,
# in each, the text.
_EMULATED = "emulated_strings"
_DECODED = "decoded_strings"
_PLAIN = "strings"
_FILE_IOCS = "file_iocs"
_KIND_SHAPE: dict[str, tuple[str, str]] = {
    _EMULATED: ("/strings/*", "/string"),
    _DECODED: ("/results/*", "/text"),
    _PLAIN: ("/strings/*", "/text"),
    _FILE_IOCS: ("/iocs/*", "/value"),
}


def _rows_and_text(structured: Any, facts: Any) -> tuple[list[Any], str]:
    """An answer's rows and the in-row path of each row's text, as declared or by its kind."""
    rows_path, text_path = _KIND_SHAPE.get(facts.kind, ("", ""))
    rows_path = facts.rows or rows_path
    text_path = facts.values.get("text") or facts.values.get("value") or text_path
    return select(structured, rows_path) if isinstance(structured, dict) else [], text_path


def _is_emulated(how: RecoveredValue) -> bool:
    """Whether a recovery is an emulator's: its recorded kind, or a stored record's tool's."""
    return tool_kinds.recovery_kind(how) == _EMULATED


def _is_decoded(how: RecoveredValue) -> bool:
    """Whether a recovery is a static decoder's: its recorded kind, or a stored record's tool's."""
    return tool_kinds.recovery_kind(how) == _DECODED


def _named(how: RecoveredValue) -> str:
    """The name a recovery's tool is stated under: its declared display name, else its name."""
    return tool_kinds.recovery_name(how)


def _emulation_admits(host: str, recovered: str, verdict: Any, spelled: str = "") -> str | None:
    """``recovered`` when a recovering tool (FLOSS or the static decoder) may stand as
    this value's source, else ``None``.

    Never under a Benign verdict, nor under one the judge did not state with a
    confidence (a fallback's default word), nor for a well-known benign host,
    nor for a name its tool spelled as code (:func:`_spelled_as_code`).
    """
    if not recovered or _is_benign_verdict(verdict) or verdict == UNSTATED_VERDICT:
        return None
    if is_well_known_benign_host(host) or _spelled_as_code(spelled):
        return None
    return recovered


def _spelled_reason(spelled: str) -> str:
    """Why a name its tool spelled as code is refused, in one bounded clause."""
    shown = spelled if len(spelled) <= _CUT_QUOTED else spelled[:_CUT_QUOTED] + "…"
    return f"its tool spells it {shown}, which reads as code, not as a host"


def _spelled_as_code(spelled: str) -> bool:
    """Whether a recovering tool's spelling of a name has the shape of a code identifier.

    A lower-case label followed by a member that begins with a capital and
    ends the name, as the tool wrote it (``time.Date``, ``cfg.Online``): a
    package or an object reaching into what it holds. A capitalised label
    that a further label follows is a host's (``cdn.Microsoft.com``).
    Capitals as such say nothing — a host is written ``Evil-C2.com`` or
    ``EVIL.COM`` as readily — and a member is an identifier's characters
    only, so a label with a hyphen is no member. ``""`` (no spelling
    recorded) asks nothing.
    """
    return bool(spelled) and _MEMBER_ACCESS.search(spelled) is not None


# A lower-case label, then a last label that begins with a capital and holds
# only an identifier's characters.
_MEMBER_ACCESS = re.compile(r"(?:^|\.)[a-z][a-z0-9_]*\.[A-Z][A-Za-z0-9_]*$")


def _spelled_name(kind: str, written: str) -> str:
    """The name a recovered value spells: a domain's whole, a URL's host as written; else ``""``.

    A URL's host is read past its scheme, its user part and its port; a host
    in brackets, or one that reads as an address, is an address and spells
    no name.
    """
    if kind == "domain":
        return written
    if kind != "url":
        return ""
    rest = written.split("://", 1)[-1]
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0].rsplit("@", 1)[-1]
    if authority.startswith("["):
        return ""
    host = authority.rsplit(":", 1)[0] if authority.count(":") == 1 else authority
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    return ""


def _is_benign_verdict(verdict: Any) -> bool:
    return str(verdict or "").strip().lower() == "benign"


def _field(obj: Any, name: str) -> Any:
    """``obj.name`` or ``obj[name]``: a report as a model or as its stored dict."""
    return obj.get(name) if isinstance(obj, dict) else getattr(obj, name, None)


def _rows_of(structured: Any, key: str) -> list[Any]:
    rows = structured.get(key) if isinstance(structured, dict) else None
    return list(rows) if isinstance(rows, list) else []


def _whole_listing(structured: Any, rows: list[Any]) -> bool:
    """Whether a paged listing's answer is every row it matched, unfiltered."""
    if not isinstance(structured, dict) or structured.get("pattern"):
        return False
    if structured.get("truncated") or int(structured.get("page_offset") or 0):
        return False
    matched = structured.get("total_matched", structured.get("total"))
    try:
        return int(matched if matched is not None else len(rows)) <= len(rows)
    except (TypeError, ValueError, OverflowError):
        return False


def _hold_out_plain(
    values: dict[str, str], plain_texts: list[tuple[str, str]]
) -> tuple[dict[str, str], dict[str, str]]:
    """Split emulated values into those only emulation read and those a plain string holds.

    Each plain text is read once for every value (:func:`first_holders`), so
    the split costs the texts' length, not the values times the texts.

    A text holds a value as a whole value only: a certificate string with
    bytes after the host (``http://ocsp.<host>0``) is not read as the plain
    copy of the decoded host. Stated residual: the benign-host list and the
    verdict gates still apply to such a value.
    """
    kept: dict[str, str] = {}
    plain: dict[str, str] = {}
    first = first_holders(values, [text for _eid, text in plain_texts])
    for value, entry in values.items():
        at = first.get(value.lower())
        holder = plain_texts[at][0] if at is not None else ""
        if holder:
            plain[value] = holder
        else:
            kept[value] = entry
    return kept, plain


def _add_emulated(
    values: dict[str, str],
    text: Any,
    entry: str,
    provenance: dict[str, list[RecoveredValue]] | None = None,
    how: RecoveredValue | None = None,
    spelled: dict[str, str] | None = None,
) -> None:
    written = str(text or "").strip()
    value = written.lower()
    if not value:
        return
    keys = [value.rstrip(".")]
    host = url_host(value)
    if host:
        keys.append(host)
    if spelled is not None:
        spelled.setdefault(keys[0], written.rstrip("."))
    for key in keys:
        values.setdefault(key, entry)
        if provenance is not None and how is not None:
            listed = provenance.setdefault(key, [])
            if how not in listed:
                listed.append(how)


def _emulator_provenance(
    row: dict[str, Any], entry: str, facts: Any, source: Any = None
) -> RecoveredValue:
    """Where an emulator says one recovered string came from: its scheme, routine and call site.

    Read where its declaration places them (``values.scheme``,
    ``places.function``, ``places.call_site``).
    """
    function = _in_row(row, facts.places.get("function", ""))
    site = _in_row(row, facts.places.get("call_site", ""))
    tool, kind, named = tool_kinds.recovery_tool(source, facts)
    return RecoveredValue(
        tool=tool,
        kind=kind,
        named=named,
        entry=entry,
        scheme=_in_row(row, facts.values.get("scheme", "")).lower(),
        functions=[function] if function else [],
        sites=[site] if site else [],
    )


def _first_in_row(row: dict[str, Any], path: str) -> Any:
    """The first value an in-row path names, as it is; ``None`` where none is."""
    found = select(row, path) if path else []
    return found[0] if found else None


def _note(names: list[str], name: str) -> None:
    if name not in names:
        names.append(name)


def _in_row(row: dict[str, Any], path: str) -> str:
    """The first value an in-row path names, as text; ``""`` where none is declared."""
    found = select(row, path) if path else []
    return str(found[0] or "") if found else ""


def _decoder_provenance(
    row: dict[str, Any], entry: str, facts: Any = None, source: Any = None
) -> RecoveredValue:
    """Where the static decoder says one decoded text came from, as its answer states it."""
    layers = [
        str(layer.get("scheme") or "")
        for layer in row.get("layers") or []
        if isinstance(layer, dict) and layer.get("scheme")
    ]
    references = [ref for ref in row.get("references") or [] if isinstance(ref, dict)]
    functions = [str(ref["function"]) for ref in references if ref.get("function")]
    sites = [str(ref["at"]) for ref in references if ref.get("at")]
    calls = [passed_to_words(ref.get("passed_to")) for ref in references]
    # The row's ``floss`` is FLOSS's routine and call site, not the decoder's
    # reading: FLOSS's own entry states it under FLOSS's name.
    tool, kind, named = (
        tool_kinds.recovery_tool(source, facts)
        if facts is not None
        else (tool_kinds.stored_tool_of_kind(_DECODED), "", "")
    )
    return RecoveredValue(
        tool=tool,
        kind=kind,
        named=named,
        entry=entry,
        scheme="+".join(part for part in [str(row.get("scheme") or ""), *layers] if part),
        offset=str(row.get("offset") or ""),
        functions=list(dict.fromkeys(functions)),
        sites=list(dict.fromkeys(sites)),
        passed_to=list(dict.fromkeys(call for call in calls if call)),
    )


def decoded_indicators(text: Any) -> list[str]:
    """The domains, addresses and URLs a recovered text holds, as the existing parsers read them.

    The one reader for both recovering tools (FLOSS and the static decoder):
    the text as one value (``ledger_projection.cell_network_values``: a URL
    and its host, an address, a name that could be a host and is not a file's
    name) and the network indicators the string sweep's own scan finds inside
    it (``tools.strings.iter_string_iocs``), so ``host:port``, a ``Host:``
    line or a URL inside a sentence yields its value. Anything else — a
    format string, a user agent, a path — holds none and is no candidate. A
    URL in a longer text that may end earlier is its shorter reading alone: a
    value here carries no note. A string that is a URL as a whole is one value,
    with its shorter reading beside it where a comma or semicolon in its path
    may end it (:func:`_cut_in_a_query`).
    """
    from malspark.reporting.ledger_projection import cell_network_values
    from malspark.tools.strings import iter_string_iocs

    whole = str(text or "").strip("\x00").strip()
    if not whole:
        return []
    found = [value for _kind, value in cell_network_values(whole, None)]
    url = found[0] if found else ""
    found.extend(
        str(row.get("value") or "")
        for row in iter_string_iocs(whole.encode("utf-8", errors="ignore"))
        if row.get("kind") in ("domain", "ip", "url")
        and row.get("notes") != URL_MAY_END_EARLIER
        and not (row.get("kind") == "url" and _cut_in_a_query(str(row.get("value")), url))
    )
    return [value for value in dict.fromkeys(found) if value]


def _cut_in_a_query(value: str, url: str) -> bool:
    """Whether ``value`` is ``url`` cut at a comma or semicolon in its query, or at one its query
    follows: such a mark is the URL's own.

    Not where another URL follows the mark, nor where it stands in the host: a list, both read.
    """
    return (
        url.startswith((f"{value},", f"{value};"))
        and "?" in url
        and "://" not in url[len(value) :]
        and url_host(value) == url_host(url)
    )


def emulation_from_ledger(ledger: Iterable[Any] | None, sample: Any = None) -> EmulatedStrings:
    """What only a recovering tool read in this run: every FLOSS and static decoder entry.

    A decoded, stack or tight string FLOSS returned, folded to lower case (a
    URL adds its host), with the entry it came from — the pack's own entry
    first, since it is issued first — and each domain, address or URL the one
    reader (:func:`decoded_indicators`) finds in it. The static decoder's
    results (``decode_string_blobs``: text the sample keeps encoded in its own
    bytes, undone by arithmetic) are a second source of the same kind: each
    domain, address or URL the same reader finds in a result's text or in a
    base64 layer under it is recorded the same way, and a text that holds none
    is no candidate. ``recovered_by`` keeps, for each
    value, every tool that recovered it with its entry, scheme, file offset
    and the functions around the code that uses it. A value the static string
    sweep also read as a whole value (the ``strings`` entries, the
    ``iocs_from_file`` rows) is held out: text the sample did not hide is not
    recovered, whatever kind a tool gave it. ``partial`` says why the record
    may not be the run's whole: no FLOSS entry listed every string it
    recovered, no decoder entry listed every result, or no ``strings`` entry
    listed every plain string, so a value past a page could be missing from
    either side. Where no strings entry listed every plain string and the
    build has the sample (``sample``, its path), the holdout asks the sample's
    own plain-string runs instead, through the readers' boundary and bounded
    in what it reads (:func:`read_the_file_text`), and the record is then
    whole on that side; a sample the reading did not read leaves the record
    partial, and its partial reason says why. Built at build time and stored on
    the report, so no kept-row cap of a section decides a publish answer.
    """
    values: dict[str, str] = {}
    provenance: dict[str, list[RecoveredValue]] = {}
    spelled: dict[str, str] = {}
    plain_texts: list[tuple[str, str]] = []
    emulated_whole = strings_whole = decoder_whole = False
    # The names each kind of entry is stated under in the partial reasons, in
    # the order the entries were met.
    emulators: list[str] = []
    decoders: list[str] = []
    sweeps: list[str] = []
    for entry in ledger or ():
        facts = tool_kinds.recovering_facts(entry)
        if facts is None or facts.kind not in _KIND_SHAPE:
            continue
        named = tool_kinds.stated_name(entry, facts)
        entry_id = str(getattr(entry, "id", "") or getattr(entry, "entry_id", "") or "")
        structured = getattr(entry, "structured", None)
        rows, text_path = _rows_and_text(structured, facts)
        if facts.kind == _EMULATED:
            _note(emulators, named)
            emulated_whole = emulated_whole or _whole_listing(structured, rows)
            scheme_path = facts.values.get("scheme", "")
            for row in rows:
                if not isinstance(row, dict):
                    continue
                if scheme_path and _in_row(row, scheme_path).lower() not in _EMULATED_KINDS:
                    continue
                how = _emulator_provenance(row, entry_id, facts, entry)
                text = _first_in_row(row, text_path)
                # The whole string, as before, and each indicator the one
                # reader finds in it, as for the decoder's texts.
                for value in [text, *decoded_indicators(text)]:
                    _add_emulated(values, value, entry_id, provenance, how, spelled)
        elif facts.kind == _DECODED:
            _note(decoders, named)
            decoder_whole = decoder_whole or _whole_listing(structured, rows)
            for row in rows:
                if not isinstance(row, dict):
                    continue
                how = _decoder_provenance(row, entry_id, facts, entry)
                texts = [_first_in_row(row, text_path)] + [
                    layer.get("text")
                    for layer in row.get("layers") or []
                    if isinstance(layer, dict)
                ]
                for text in texts:
                    for value in decoded_indicators(text):
                        _add_emulated(values, value, entry_id, provenance, how, spelled)
        elif facts.kind == _PLAIN:
            _note(sweeps, named)
            strings_whole = strings_whole or _whole_listing(structured, rows)
            plain_texts.extend(
                (entry_id, str(_first_in_row(row, text_path) or "").lower())
                for row in rows
                if isinstance(row, dict) and _first_in_row(row, text_path)
            )
        else:
            plain_texts.extend(
                (entry_id, str(_first_in_row(row, text_path) or "").lower())
                for row in rows
                if isinstance(row, dict) and _first_in_row(row, text_path)
            )
    kept, plain = _hold_out_plain(values, plain_texts)
    answer = (
        read_the_file_text(sample, plain=kept) if kept and not (sweeps and strings_whole) else None
    )
    read = isinstance(answer, Mapping) and bool(answer.get("read"))
    if read:
        held = {str(value) for value in answer.get("plain") or ()}  # type: ignore[union-attr]
        plain.update({value: PLAIN_IN_THE_FILE for value in kept if value.lower() in held})
        kept = {value: entry for value, entry in kept.items() if value.lower() not in held}
    why: list[str] = []
    if emulators and not emulated_whole:
        why.append(EMULATOR_PARTIAL.format(tools=" or ".join(emulators)))
    if decoders and not decoder_whole:
        why.append(DECODER_PARTIAL.format(tools=" or ".join(decoders)))
    if kept and not (sweeps and strings_whole) and not read:
        said = " or ".join(sweeps) or tool_kinds.stored_word_of_kind(_PLAIN)
        unread = answer.get("why") if isinstance(answer, Mapping) else ""
        why.append(
            SWEEP_PARTIAL.format(tools=said)
            + (f", and the sample's own text was not read ({unread})" if unread else "")
        )
    # Every string FLOSS recovered is a value of the record, and most are not
    # network values: the stored provenance is kept for the values the decoder
    # read and for the FLOSS values that are a domain, an address or a URL.
    # A value with none stored is FLOSS's (``recovered_by_words``).
    return EmulatedStrings(
        values=kept,
        plain=plain,
        partial="; ".join(why),
        recovered_by={
            key: provenance[key]
            for key in kept
            if key in provenance
            and (
                any(not _is_emulated(how) for how in provenance[key])
                or key in decoded_indicators(key)
            )
        },
        spelled={key: spelled[key] for key in kept if key in spelled},
    )


def read_the_file_text(sample: Any, plain: Iterable[str] = (), cut: Iterable[str] = ()) -> Any:
    """What the sample's own text says of asked values, through the readers' boundary.

    The platform's reading of the file's text (``tools.readers`` ``file_text``:
    ``tools.strings.file_text_reading``), run where that reading runs and
    bounded in what it reads; ``None`` with no sample, and the reading's
    ``read`` false and ``why`` when it did not read it.
    """
    if not sample:
        return None
    from malspark.tools.readers import SampleReaders

    path = str(sample)
    try:
        answer = SampleReaders(sample_path=path).read(
            "file_text", path=path, plain=sorted(set(plain)), cut=sorted(set(cut))
        )
    except Exception as exc:  # noqa: BLE001 — a reading that failed reads nothing
        return {"read": False, "why": f"the reading failed ({type(exc).__name__})"}
    return answer if isinstance(answer, Mapping) else None


def with_cuts_from_the_file(rows: Iterable[Any], sample: Any) -> None:
    """Mark each path or registry key row the sweep cut out of a longer token of the sample.

    The run's record of the cut (``StringIOC.cut_from``), read from the
    sample's own text as the sweep reads it (:func:`read_the_file_text`): no
    tool answer carries it. A row the reading cannot place keeps its standing.
    """
    asked = [row for row in rows if getattr(row, "kind", "") in _CUT_KINDS]
    if not asked:
        return
    answer = read_the_file_text(sample, cut=(str(row.value).lower() for row in asked))
    tokens = answer.get("cut") if isinstance(answer, Mapping) and answer.get("read") else None
    if not isinstance(tokens, Mapping):
        return
    for row in asked:
        token = tokens.get(str(row.value).lower())
        if token:
            row.cut_from = str(token)


# The kinds the sweep's pattern can cut out of a longer token.
_CUT_KINDS = frozenset({"path", "registry"})


# What the plain-copy holdout names as the holder when it read the sample's bytes.
PLAIN_IN_THE_FILE = "the sample's own bytes"


def recovered_network_values(record: EmulatedStrings) -> list[str]:
    """Each domain, address and URL the record holds, as the recovering tool spelled it.

    Read from the record :func:`emulation_from_ledger` built: every value of
    its ``recovered_by`` (a value the string sweep also read is held out as
    plain and is not one), in the spelling the tool wrote (``spelled``).
    """
    return [record.spelled.get(key, key) for key in record.recovered_by]


# Why a record read back from a stored report is partial: it holds only the
# rows the report's sections kept.
_FROM_KEPT_ROWS = "read from the kept rows of a report stored before the record existed"


def _row_field(path: str) -> str:
    """The field a declared path names in a flat row (``/string`` → ``string``), or ``""``."""
    name = str(path or "").strip("/")
    return "" if not name or "/" in name or "*" in name else name


def _emulated_columns(
    section: Any, columns: list[str], index: Mapping[str, Any]
) -> tuple[int, int] | None:
    """Where a stored table of an emulator's strings holds a row's scheme and text, or ``None``.

    A table drawn from the answers of a tool of the emulated-strings kind,
    read by the entry that opened it (``tool_kinds.section_entry``), whose
    columns are the fields that tool's declaration reads a row's scheme and
    text under (``values``): the generic block's table of the rows, never its
    field and value block. A section that records no tool it came from is
    read by the first entry it cites.
    """
    entry: Any = tool_kinds.section_entry(section, index)
    if not tool_kinds.section_tool(section):
        cited = [str(i) for i in (_field(section, "evidence_ids") or [])]
        entry = index.get(cited[0]) if cited and cited[0] in index else None
    if entry is None:
        return None
    facts = tool_kinds.facts_of(entry)
    if facts is None or facts.kind != _EMULATED:
        return None
    scheme = _row_field(facts.values.get("scheme", ""))
    text = _row_field(facts.values.get("text", ""))
    if scheme and text and scheme in columns and text in columns:
        return columns.index(scheme), columns.index(text)
    return None


def emulation_record(report: Any) -> EmulatedStrings:
    """The report's record of what only a recovering tool (FLOSS or the static decoder) read.

    The one built from the ledger at build time (``emulated_strings``), or, for
    a report stored before it existed, one read from the report's kept section
    rows — an emulator's strings table (:func:`_emulated_columns`) and the
    sweep's ``strings`` and string rows — and marked partial, because a
    section keeps a bounded number of rows.
    """
    stored = _field(report, "emulated_strings")
    if stored:
        return (
            stored
            if isinstance(stored, EmulatedStrings)
            else EmulatedStrings.model_validate(stored)
        )
    index = {
        str(_field(row, "id") or ""): str(_field(row, "agent") or "")
        for row in (_field(report, "evidence_index") or [])
    }
    rows_by_id = tool_kinds.index_by_id(_field(report, "evidence_index") or [])
    values: dict[str, str] = {}
    plain_texts: list[tuple[str, str]] = []
    for section in _field(report, "sections") or []:
        key = str(_field(section, "key") or "")
        columns = [str(c) for c in (_field(section, "columns") or [])]
        ids = [str(i) for i in (_field(section, "evidence_ids") or [])]
        rows = _field(section, "rows") or []
        emulated = _emulated_columns(section, columns, rows_by_id)
        if emulated is not None and ids:
            entry = next((i for i in ids if index.get(i) == "pipeline"), ids[0])
            at_kind, at_string = emulated
            for row in rows:
                if len(row) > max(at_kind, at_string) and (
                    str(row[at_kind]).strip().lower() in _EMULATED_KINDS
                ):
                    for value in [row[at_string], *decoded_indicators(row[at_string])]:
                        _add_emulated(values, value, entry)
        elif key == "strings" and "Text" in columns:
            at_text = columns.index("Text")
            plain_texts.extend(
                (ids[0] if ids else "", str(row[at_text]).lower())
                for row in rows
                if len(row) > at_text
            )
    static = _field(report, "static")
    for row in _field(static, "interesting_strings") or [] if static is not None else []:
        plain_texts.append(("", str(_field(row, "value") or "").lower()))
    kept, plain = _hold_out_plain(values, plain_texts)
    return EmulatedStrings(values=kept, plain=plain, partial=_FROM_KEPT_ROWS if values else "")


def bound_kwargs(report: Any, kind: str, value: str) -> dict[str, str]:
    """``{"bound": <the chain>, "verdict"}`` for a value the report binds, else ``{}``.

    Read from the report's record (``bound_values``, built from the ledger at
    build time by ``call_bindings``); the value is matched whole, as the
    decoder wrote it. The verdict is read as stated only when the judge gave it
    a confidence.
    """
    from malspark.reporting.call_bindings import binding_words, bound_value

    found = bound_value(report, kind, value)
    if found is None:
        return {}
    said = binding_words(found)
    stated = _field(report, "overall_confidence") is not None
    return {
        "bound": said,
        "verdict": _field(report, "verdict") if stated else UNSTATED_VERDICT,
    }


# The verdict a record is asked under when the judge stated none with a
# confidence: a fallback's default word is not a verdict anybody stated.
UNSTATED_VERDICT = "unstated"


def emulation_kwargs(
    report: Any, kind: str, value: str, record: EmulatedStrings | None = None
) -> dict[str, Any]:
    """The rule's emulation arguments for one value of one report.

    ``recovered`` (the reason, with the record's partiality where it has
    any), ``verdict`` and the name as the recovering tool spelled it
    (``spelled``, where the record holds one) for a value only emulation
    recovered; ``also_plain``
    (the sweep's entry) for one the static sweep read too; nothing otherwise.
    The verdict is read as stated only when the judge gave it a confidence.
    A sandbox row's ``unattributed``, ``kept_by`` and ``mentioned_by`` (:func:`sandbox_row_kwargs`)
    ride along, so every surface that asks the rule of a network value — the
    IOC table, the export, ``/iocs``, the judge's values — reads one decision.
    """
    if kind not in ("domain", "ip", "url"):
        return {}
    observed: dict[str, str] = (
        dict(sandbox_row_kwargs(report, kind, value)) if report is not None else {}
    )
    if kind == "domain" and report is not None:
        key = _value_key("domain", value)
        carried_by = published_url_hosts(report).get(key)
        if carried_by:
            observed["in_published_url"] = carried_by[0]
            if (
                is_shared_hosting_tenant(key)
                and _network_index(report).get(("domain", key)) is None
            ):
                # The URL's row is the name's only record: its source is the
                # URL's, not evidence of the name's own.
                observed["url_only"] = "the published URL is its only record"
            if "kept_by" not in observed:
                observed.update(
                    kept_kwargs(report, "domain", key, _network_index(report).get(("domain", key)))
                )
    found = emulation_record(report) if record is None else record
    key = str(value or "").strip().lower().rstrip(".")
    if key in found.plain:
        return {"also_plain": found.plain[key] or "the strings entry", **observed}
    entry = found.values.get(key)
    if not entry:
        return dict(observed)
    first = next(iter(found.recovered_by.get(key) or []), None)

    decoded = first is not None and _is_decoded(first)
    said = (
        DECODED_FROM_THE_BYTES_TEMPLATE.format(tool=_named(first))
        if first is not None and decoded
        else ""
    )
    reason = f"{said or RECOVERED_BY_EMULATION}, {entry}"
    if found.partial:
        reason += f" (the record is partial: {found.partial})"
    stated = _field(report, "overall_confidence") is not None
    spelled = _spelled_name(kind, found.spelled.get(key, ""))
    return {
        "recovered": reason,
        "verdict": _field(report, "verdict") if stated else UNSTATED_VERDICT,
        **({"spelled": spelled} if spelled else {}),
        **observed,
    }


def _recovery_words(
    how: RecoveredValue, entries: Sequence[str] = (), word: Callable[[str], str] = str
) -> str:
    """One tool's recovery of a value, as the IOC table states it.

    ``entries`` are the entries that recorded this same recovery, the place
    and all, in place of ``how.entry`` alone: the place is stated once after
    them; ``word`` writes each name, entry and place (:func:`recovered_by_words`).
    """
    named = ", ".join(map(word, entries)) if entries else (word(how.entry) if how.entry else "")
    head = f"{word(_named(how))}, {named}" if named else word(_named(how))
    where = _recovery_place(how, word)
    return f"{head} ({', '.join(where)})" if where else head


def _recovery_place(how: RecoveredValue, word: Callable[[str], str] = str) -> list[str]:
    """Where in the file one tool's recovery of a value stands, each value by ``word``."""
    where: list[str] = []
    if how.scheme:
        where.append(f"{word(how.scheme)} string" if _is_emulated(how) else word(how.scheme))
    if how.offset:
        where.append(f"at file offset {word(str(how.offset))}")
    if _is_emulated(how) and how.scheme == "decoded":
        # An emulator's decoded string names the routine that decoded it and where
        # that routine was called, which is the emulator's own wording.
        if how.functions:
            where.append("routine " + ", ".join(map(word, how.functions)))
        if how.sites:
            where.append("called at " + ", ".join(map(word, how.sites)))
    else:
        if how.functions:
            where.append("in function " + ", ".join(map(word, how.functions)))
        if how.sites:
            where.append("used at " + ", ".join(map(word, how.sites)))
        if how.passed_to:
            where.extend(map(word, how.passed_to))
    return where


def recovered_entries(record: EmulatedStrings, kind: str, value: str) -> list[str]:
    """The ledger entries of the tools that recovered a network value the sample hid.

    The entries :func:`recovered_by_words` names, from the same record; empty
    for any other value.
    """
    if kind not in ("domain", "ip", "url"):
        return []
    key = str(value or "").strip().lower().rstrip(".")
    entry = record.values.get(key)
    if not entry:
        return []
    listed = [how.entry for how in record.recovered_by.get(key) or [] if how.entry]
    return list(dict.fromkeys(listed or [entry]))


def recovered_by_words(
    record: EmulatedStrings, kind: str, value: str, word: Callable[[str], str] = str
) -> str:
    """Which tools recovered a network value the sample hid, and where; ``""`` for any other.

    Read from the run's record (:func:`emulation_record`): every tool that
    recovered the value, its entry, the scheme, the file offset and the
    functions around the code that uses it. A value the static sweep also read
    is the sweep's and states none. A record stored before ``recovered_by``
    existed names the entry and FLOSS, the only tool such a record was built
    from. ``word`` writes each name, entry and place a recovery holds, as
    recorded unless a renderer writes it by its own rule.
    """
    if kind not in ("domain", "ip", "url"):
        return ""
    key = str(value or "").strip().lower().rstrip(".")
    entry = record.values.get(key)
    if not entry:
        return ""
    stored = RecoveredValue(tool=tool_kinds.stored_tool_of_kind(_EMULATED), entry=entry)
    listed = record.recovered_by.get(key) or [stored]
    # One tool's same recovery from two of its calls (the pack's and an
    # analyst's) is one place with two entries, stated once.
    places: dict[tuple[str, tuple[str, ...]], tuple[RecoveredValue, list[str]]] = {}
    for how in listed:
        _first, entries = places.setdefault((_named(how), tuple(_recovery_place(how))), (how, []))
        if how.entry and how.entry not in entries:
            entries.append(how.entry)
    return "; ".join(_recovery_words(how, entries, word) for how, entries in places.values())


_WHOLE_DIGEST_RE = re.compile(r"^[0-9a-fA-F]+$")
_DIGEST_HEX_LENGTHS = frozenset({32, 40, 56, 64, 96, 128})


def _is_a_whole_digest(value: Any) -> bool:
    """Whether ``value`` is hex of a digest's own length."""
    text = str(value or "").strip()
    return bool(_WHOLE_DIGEST_RE.match(text)) and len(text) in _DIGEST_HEX_LENGTHS


# What a bare source name admits a row as, in words: the rule answers some rows
# by who recorded them, and a reader is owed the sentence.
_SOURCE_WORDS = {
    "sandbox": "the sandbox recorded it",
    "identity": "the sample's own digest",
    "persistence": "a persistence mechanism this run recorded",
    "static": "a file a static tool carved out of the sample",
    "judge": "the judge's indicator, which the rule publishes",
    "analyst": "an analyst listed it",
}


# What a verdict-withheld answer says of what the evidence held, before it in brackets.
EVIDENCE_ALONE = "the evidence alone would publish it"
# What the publish rule's lookup (:func:`second_source`) found for a value asked as
# the string sweep's that it refused: said after the row the value is from.
LOOKUP_FOUND_NO_SECOND_SOURCE = "the publish rule's lookup found no second source"
# The source of a row asked as the string sweep's that no sweep row holds, by the
# source the row records (``strings``, or none).
NO_SWEEP_ROW = "its row's source is {source} and no row of the string sweep holds it"
NO_SWEEP_ROW_NO_SOURCE = "its row records no source and no row of the string sweep holds it"
# A value the judge's indicator names and no tool's row holds, asked as the
# string sweep's (``judge_value_answer``): it has no row of its own to name.
JUDGE_S_INDICATOR = "the judge's indicator"
NO_SWEEP_ROW_NAMED_BY = "{named_by} names it and no row of the string sweep holds it"
# A sweep row that records no entry (a report stored before rows recorded one).
ROW_WITHOUT_ENTRY = "its row records no entry and its source is {source}"
ROW_WITHOUT_ENTRY_OR_SOURCE = "its row records no entry and no source"
# The counts a reputation record carries (``network_extractor.corroboration_reason``).
_REPUTATION_COUNTS = ("malicious", "suspicious")


def strings_source(
    value: Any, corroborating: Any, source: str | None = "strings", *, named_by: str = ""
) -> str:
    """Where a value asked as the string sweep's is from, as the run's record names it.

    The rows that hold it (:attr:`SecondSources.swept`), each named by the
    tool and the entry it records (``the row from iocs_from_file (ev_0006)
    holds it``), an entry the index names no tool for by its id after the
    named ones; a row that records no entry by that and its source
    (:data:`ROW_WITHOUT_ENTRY`); a value no sweep row holds by the source its
    own row records (:data:`NO_SWEEP_ROW`), or, for a value with no row of its
    own, by what names it (``named_by``, :data:`NO_SWEEP_ROW_NAMED_BY`). It
    says which record holds the value, never what the file holds, and never
    calls a row the file's sweep: a row may come from a text a model passed to
    an extractor.
    """
    record = _as_record(corroborating)
    held = record.swept.get(str(value or "").strip().lower())
    recorded = str(source or "").strip()
    if held is None and named_by:
        return NO_SWEEP_ROW_NAMED_BY.format(named_by=named_by)
    if held is None:
        return NO_SWEEP_ROW.format(source=recorded) if recorded else NO_SWEEP_ROW_NO_SOURCE
    if not held:
        if not recorded:
            return ROW_WITHOUT_ENTRY_OR_SOURCE
        return ROW_WITHOUT_ENTRY.format(source=recorded)
    by_tool: dict[str, list[str]] = {}
    for tool, entry in held:
        by_tool.setdefault(tool, []).append(entry)
    named = [f"{tool} ({', '.join(ids)})" for tool, ids in by_tool.items() if tool]
    # An entry the index does not name a tool for is said by its id alone, after the named.
    named += [entry for tool, entry in held if not tool]
    one = len(held) < 2
    # Joined by "and" alone, so the part holds no "," outside a bracket.
    rows, verb = ("row", "holds") if one else ("rows", "hold")
    return f"the {rows} from {' and '.join(named)} {verb} it"


def holds_a_reputation_record(reputation: Any) -> bool:
    """Whether a row's reputation field is a provider's record: it names its source or a count.

    An empty or failed shell is no record (``enrichment.orchestrator``).
    """
    return isinstance(reputation, dict) and (
        bool(reputation.get("source")) or any(key in reputation for key in _REPUTATION_COUNTS)
    )


def strings_refusal(
    kind: str,
    value: Any,
    corroborating: Any,
    reputation: Any = None,
    recovered: str = "",
    source: str | None = "strings",
    *,
    named_by: str = "",
) -> str:
    """The refusing part of a value asked as the string sweep's that nothing admitted.

    The row it is from (:func:`strings_source`, ``named_by`` naming what names
    a value with no row of its own), then what the deciding test
    found, in its own names, its finding the publish rule's: for a domain, an
    address or a URL, what the publish rule read (a recovery of it, and a
    reputation record for it, or for a URL's host, said as given or not
    given, :func:`holds_a_reputation_record`); for any other kind, that the
    publish rule's lookup (:func:`second_source`) found no second source,
    which is the only way such a value reaches this answer. One part, no
    ``;`` or ``,`` in the platform's words, so a writer restates it whole in a
    bracket or out of one.
    """
    said = strings_source(value, corroborating, source, named_by=named_by)
    if kind not in NETWORK_KINDS:
        return f"{said} and {LOOKUP_FOUND_NO_SECOND_SOURCE}"
    recovery = "did not admit its recovery" if recovered else "found no recovery of it"
    of = "for its host" if kind == "url" else "for it"
    record = (
        f"read a reputation record {of} with no malicious or suspicious count above zero"
        if holds_a_reputation_record(reputation)
        else f"read no reputation record {of}"
    )
    return f"{said} and the publish rule {recovery} and {record}"


def published_because(reason: str) -> str:
    """The publish rule's reason for a row, as a sentence a reader can check."""
    said = str(reason or "").strip()
    return _SOURCE_WORDS.get(said.lower(), said)


def yes_because(reason: str) -> str:
    """``yes: <why>``: the answer every published row prints, on every surface."""
    return f"yes: {published_because(reason)}"


def publishes(answer: Any) -> bool:
    """Whether a publish answer publishes: ``yes``, with or without its reason."""
    text = str(answer or "").strip()
    return text == "yes" or text.startswith("yes:")


def publish_answer(
    kind: str,
    value: str,
    source: Any,
    reputation: Any = None,
    *,
    corroborating: SecondSources | str = "",
    recovered: str = "",
    verdict: Any = None,
    also_plain: str = "",
    unattributed: str = "",
    kept_by: str = "",
    mentioned_by: str = "",
    in_published_url: str = "",
    listed_by: str = "",
    seen_in: str = "",
    tool_search: str = "",
    asked_in: str = "",
    untold: str = "",
    kept_address: str = "",
    judge_only: str = "",
    url_only: str = "",
    bound: str = "",
    stated: Any = None,
    spelled: str = "",
    digest: str = "",
    judge_s_value: bool = False,
    judge_names_none: bool = False,
    extracted: str = "",
    extracted_alone: bool = False,
    extracted_role: str = "",
    report: Any = None,
) -> str:
    """The publish rule's answer for one row, as the report prints it.

    The rule's answer on the evidence (:func:`_evidence_answer`); and where
    that answer publishes the row, a value only further detonations launched
    with it observed, which their launch text supplies, is refused, whoever
    recorded or named it (``launch_echo.launch_supplied_refusal``, read off
    ``report``, the report the row is of, which every call site passes; an
    analysis row's cited holders, ``stated.holders``, are its citations); then
    a file or stream value named by a name the platform gave a member of an archive it
    submitted is refused (``platform_names.platform_given_refusal``), which
    the analysis's route asks after its placement check instead. A row that
    answer refuses keeps its own reason, and the sample's own digests are not
    asked.
    """
    answer = _evidence_answer(
        kind,
        value,
        source,
        reputation,
        corroborating=corroborating,
        recovered=recovered,
        verdict=verdict,
        also_plain=also_plain,
        unattributed=unattributed,
        kept_by=kept_by,
        mentioned_by=mentioned_by,
        in_published_url=in_published_url,
        listed_by=listed_by,
        seen_in=seen_in,
        tool_search=tool_search,
        asked_in=asked_in,
        untold=untold,
        kept_address=kept_address,
        judge_only=judge_only,
        url_only=url_only,
        bound=bound,
        stated=stated,
        spelled=spelled,
        digest=digest,
        judge_s_value=judge_s_value,
        judge_names_none=judge_names_none,
        extracted=extracted,
        extracted_alone=extracted_alone,
        extracted_role=extracted_role,
    )
    if report is None or digest or not publishes(answer):
        return answer
    from malspark.reporting.launch_echo import launch_supplied_refusal

    supplied = launch_supplied_refusal(
        report,
        kind,
        str(value or "").strip(),
        cited=stated.holders if stated is not None else None,
    )
    if supplied:
        return refused(supplied)
    if stated is not None:
        # The analysis's route asks the next rule after its placement check
        # (``stated_host_values.identifier_answers``).
        return answer
    from malspark.reporting.platform_names import platform_given_refusal

    given = platform_given_refusal(report, kind, str(value or "").strip())
    return refused(given) if given else answer


def _evidence_answer(
    kind: str,
    value: str,
    source: Any,
    reputation: Any = None,
    *,
    corroborating: SecondSources | str = "",
    recovered: str = "",
    verdict: Any = None,
    also_plain: str = "",
    unattributed: str = "",
    kept_by: str = "",
    mentioned_by: str = "",
    in_published_url: str = "",
    listed_by: str = "",
    seen_in: str = "",
    tool_search: str = "",
    asked_in: str = "",
    untold: str = "",
    kept_address: str = "",
    judge_only: str = "",
    url_only: str = "",
    bound: str = "",
    stated: Any = None,
    spelled: str = "",
    digest: str = "",
    judge_s_value: bool = False,
    judge_names_none: bool = False,
    extracted: str = "",
    extracted_alone: bool = False,
    extracted_role: str = "",
) -> str:
    """The publish rule's answer for one row on the evidence, as the report prints it.

    ``yes: <reason>`` with the reason :func:`indicator_publish_reason` gave, in
    words (:func:`published_because`), or ``no: <reason>`` naming the half of
    it that refused the row, given as its parts (``publish_parts.PublishAnswer``):
    each test that refused it, then what the record holds that did not decide.
    The decision is that function's and nothing here decides anything: the
    reason is read back from the same questions it asks, in the same order.
    ``corroborating`` is the run's second-source record
    (:func:`corroborating_values`), asked whole-value for a string row the way
    the export asks it.

    A value the evidence would publish and the verdict's table withholds
    (:func:`withheld_by_the_verdict`) is ``no: <the verdict's reason>; the evidence
    alone would publish it (<what it stands on>)``: the verdict first, and what the
    evidence said of it kept after it as a clause of its own, the judge's keep among it.
    """
    text = str(value or "").strip()
    from_strings = str(source or "").strip().lower() in ("", "strings")
    corroborated = second_source(text, corroborating, path=kind == "path") if from_strings else ""
    admitted = (
        "identity"
        if digest
        else _evidence_reason(
            kind,
            text,
            source,
            reputation,
            corroborated_by=corroborated,
            recovered=recovered,
            verdict=verdict,
            unattributed=unattributed,
            kept_by=kept_by,
            in_published_url=in_published_url,
            kept_address=kept_address,
            url_only=url_only,
            bound=bound,
            stated=stated,
            spelled=spelled,
            judge_s_value=judge_s_value,
            extracted=extracted,
            extracted_alone=extracted_alone,
            extracted_role=extracted_role,
        )
    )
    withheld = withheld_by_the_verdict(verdict, digest)
    if admitted and withheld:
        return refused(withheld, facts=(f"{EVIDENCE_ALONE} ({published_because(admitted)})",))
    if admitted:
        return yes_because(admitted)
    if stated is not None:
        from malspark.reporting.stated_host_values import stated_refusal

        return refused(stated_refusal(stated, verdict))
    if kind == "ip" and is_public_resolver(text):
        return public_resolver_reason(unattributed, listed_by, mentioned_by)
    if kind == "url" and is_public_resolver(url_host(text).strip("[]")):
        return public_resolver_reason(unattributed, listed_by, mentioned_by)
    if extracted:
        why = _extraction_refusal(kind, text, extracted_alone, extracted_role, verdict)
        return refused(f"{extracted}, but {why}")
    # The host test decides and gives its reason: one function each
    # (``host_is_public`` is ``host_failure(h) == ""``, and a URL's is
    # ``url_failure``).
    failure = (
        domain_failure(text) if kind == "domain" else url_failure(text) if kind == "url" else ""
    )
    if kind == "domain" and failure:
        return refused(HOST_TEST_FOUND.format(reason=f"it fails the host test: {failure}"))
    if kind == "url" and failure:
        return refused(HOST_TEST_FOUND.format(reason=failure))
    if kind == "ip" and not address_is_publishable(text, source):
        return refused(NO_INDICATOR_ADDRESS)
    if kind == "url" and _on_an_unpublished_address(text, source):
        return refused(f"its host {url_address(text)} is {NO_INDICATOR_ADDRESS}")
    if kind == "domain" and in_published_url and is_well_known_benign_host(text):
        return not_kept_reason(
            f"{BENIGN_NAME_IN_A_URL} ({in_published_url})", mentioned_by, listed_by
        )
    if kind == "domain" and in_published_url and is_shared_hosting_tenant(text):
        return not_kept_reason(
            f"{TENANT_NAME_IN_A_URL} ({in_published_url})", mentioned_by, listed_by
        )
    if not from_strings and kind in REGISTRY_KINDS and catalogue_registry_reason(kind, text):
        why = catalogue_registry_reason(kind, text)
        every_host_s = kind == "registry_value" and why != SETTING_REASON
        return refused(why, facts=(DATA_ALONE_IS_THE_SAMPLE_S,) if every_host_s else ())
    if unattributed and kind in ASKED_HOST_KINDS:
        return refused(unattributed, untold)
    if unattributed and kind in CAPTURE_KINDS:
        return refused(unattributed)
    if (
        kind in HOST_KINDS
        and _recorded_by_the_sandbox(source)
        and _host_value_could_publish(kind, text)
    ):
        return refused(HOST_ROW_NOT_NAMED)
    if unattributed and kind in ("ip", "domain", "url"):
        recovery = _recovery_refusal(recovered, verdict, url_host(text) if kind == "url" else text)
        if untold:
            # Each test that closed a way is its own refusing part: the
            # sandbox's fact, why the judge's keep publishes nothing, and a
            # recovery's own refusal; who listed and who mentioned it are facts.
            return refused(
                unattributed,
                untold,
                recovery,
                facts=(f"{listed_by} lists it" if listed_by else "", _mentioned(mentioned_by)),
            )
        # A recovering tool read the value too, and its own refusal stands:
        # both are stated, each its own part.
        return not_kept_reason(unattributed, mentioned_by, listed_by, recovery)
    if kind == "email" and not email_is_publishable(text):
        return refused(HOST_TEST_FOUND.format(reason=email_failure(text)))
    if kind == "email" and from_strings and not _mailbox_host_stands(text, corroborated):
        return refused("its domain part reads as code in the file, not as a host")
    if kind == "path" and not path_names_a_file(text):
        return refused("names a directory or a root, not a file")
    # The shape of a value the string sweep read is its reason where it is
    # what refused a value a second source holds; one nothing else holds is
    # refused for that first, as before the shape was asked.
    if kind == "path" and corroborated and not judge_s_value and _string_path_shape(text):
        return refused(_string_path_shape(text))
    # The catalogue refuses a path of the file's text whose shape stands (or
    # is not asked), whatever holds it: its reason is the refusing part. What
    # the record holds stays as facts after it, every fact the refusal it
    # replaces carried: the row the value is from, a second source that holds
    # it or, where none does, that the publish rule's lookup found none and
    # each holder an analyst section cites; a recovery of the value; and what
    # a search for a judge's value found.
    catalogue = _catalogue_reason(
        kind,
        text,
        from_strings=from_strings,
        shape_asked=kind == "path" and not judge_s_value and bool(_string_path_shape(text)),
    )
    if catalogue:
        found = (
            (
                search_found(seen_in, tool_search or SEARCHED_THE_RUN),
                f"{listed_by} lists it" if listed_by else "",
            )
            if seen_in
            else ()
        )
        return refused(
            catalogue,
            facts=(
                strings_source(
                    text,
                    corroborating,
                    source,
                    named_by=JUDGE_S_INDICATOR if judge_s_value and seen_in else "",
                ),
                published_because(corroborated) if corroborated else LOOKUP_FOUND_NO_SECOND_SOURCE,
                recovered,
                *found[:1],
                *(
                    ()
                    if corroborated
                    else second_source_refusal_parts(text, corroborating, path=True)
                ),
                *found[1:],
            ),
        )
    if kind == "hash" and not _is_a_whole_digest(text):
        return refused("not a whole digest")
    if bound and _is_benign_verdict(verdict):
        return refused(
            f"{BOUND}, but the verdict is Benign, which publishes no malicious indicator"
        )
    if bound and verdict == UNSTATED_VERDICT:
        return refused(f"{BOUND}, but the judge stated no verdict with a confidence")
    if bound and kind == "user_agent" and reads_as_a_browser_user_agent(text):
        # The binding, "but" its browser shape: one refusing part, as a
        # refused recovery's is.
        return refused(f"{bound}; {BROWSER_LIKE}")
    if recovered and _is_benign_verdict(verdict):
        return refused(
            f"{recovered}, but the verdict is Benign, which publishes no malicious indicator"
        )
    if recovered and verdict == UNSTATED_VERDICT:
        return refused(f"{recovered}, but the judge stated no verdict with a confidence")
    if recovered and _spelled_as_code(spelled):
        # The reason refuses; the recovery it refuses is a fact after it.
        return refused(_spelled_reason(spelled), facts=(recovered,))
    if also_plain:
        return refused(
            f"also a plain string in the file ({also_plain}), so not a value the sample hid"
        )
    if recovered and is_well_known_benign_host(url_host(text) if kind == "url" else text):
        host = url_host(text) if kind == "url" else text
        return refused(_of_its_category(f"{recovered}, but it is a well-known benign host", host))
    if recovered and kind == "url" and on_a_denied_url_host(text):
        return refused(f"{recovered}, but it is on a developer or package-registry host")
    if listed_only_by_an_analyst(kind, source):
        return listing_reason(
            kind,
            listed_by,
            seen_in,
            tool_search or SEARCHED_THE_RUN,
            asked_in,
            judge_names_none=judge_names_none,
        )
    if kind == "command":
        return refused("a command line is not an indicator this run publishes")
    if kind in BOUND_ONLY_KINDS:
        return refused(NOT_BOUND)
    if kind != "hash" and (kind not in _PATTERNED_KINDS or indicator_pattern(kind, text) is None):
        return refused("the export has no object for this kind")
    if judge_only and not seen_in and not untold:
        return judge_only
    network = kind in NETWORK_KINDS
    holders = (
        second_source_refusal_parts(text, corroborating, network=network, path=kind == "path")
        if from_strings
        else ()
    )
    # Where the publish rule searched for a listed value, what the search
    # found and who lists it are facts after the refusal its own tests give:
    # the search decides nothing.
    searched = (
        (
            search_found(seen_in, tool_search or SEARCHED_THE_RUN),
            f"{listed_by} lists it" if listed_by else "",
        )
        if seen_in
        else ()
    )
    if holders and holders[0] == CUT_REASON:
        # The cut refuses; the string as the record keeps it is a fact.
        return refused(CUT_REASON, facts=(*holders[1:], *searched))
    # The row it is from and what the deciding test found refuse it, as one
    # part; each holder an analyst section cites is a fact of its own.
    return refused(
        strings_refusal(
            kind,
            text,
            corroborating,
            reputation,
            recovered,
            source,
            # A judge's value the search was run for has no row of its own.
            named_by=JUDGE_S_INDICATOR if judge_s_value and (seen_in or judge_only) else "",
        )
        if from_strings
        else f"its row's source is {source}",
        facts=(*searched[:1], *holders, untold, *searched[1:]),
    )


def extracted_answer(report: Any, one: ExtractedOccurrence) -> str:
    """The one publish rule's answer for an address the sandbox extracted by itself."""
    return publish_answer(
        one.kind,
        one.value,
        EXTRACTED_SOURCE,
        verdict=stated_verdict(report),
        report=report,
        **extraction_kwargs(one),
    )


def corroborating_values(report: Any, corpus: Any = None) -> SecondSources:
    """The run's second-source record, as :func:`publish_answer` asks it."""
    return _corroborating_values(report, corpus)


def judge_value_answer(
    report: Any, kind: str, value: str, corroborating: SecondSources | str
) -> str:
    """The one publish rule's answer for a value the judge's indicator names.

    Asked as :func:`_judge_value_answer` asks it; a value that refuses and the
    sandbox extracted is asked as the extraction's row is, whose answer the IOC
    table prints for it (``builder._with_the_extracted``).
    """
    answer = _judge_value_answer(report, kind, value, corroborating)
    said = {} if publishes(answer) else _extraction_of(report, kind, str(value or "").strip())
    if not said:
        return answer
    verdict = stated_verdict(report)
    extracted = publish_answer(
        kind, str(value).strip(), EXTRACTED_SOURCE, verdict=verdict, report=report, **said
    )
    return extracted if publishes(extracted) else answer


def _judge_value_answer(
    report: Any, kind: str, value: str, corroborating: SecondSources | str
) -> str:
    """The one publish rule's answer for a value the judge's indicator names.

    The judge asserting a value is not a second source for it — the export
    used to take "the judge said so" as one, and a certificate authority's host
    the judge copied out of the strings table was published, fed and drafted
    an alert for. So the value is asked exactly as the report's own row for it
    is: a network value with the source and reputation of its row in the
    network block where the block has one, the sample's own digest as its
    identity, and anything else as the string sweep's, with the run's
    second-source record (:func:`corroborating_values`) asked whole-value.
    ``yes`` or ``no: <reason>``, as :func:`publish_answer` writes it.
    """
    text = str(value or "").strip()
    kind = kind_as_recorded(report, kind, text)
    network = getattr(report, "network", None)
    # The verdict every row is asked under, so the judge's value reads the
    # verdict's table as the row of the same value does.
    verdict = stated_verdict(report)
    said = bound_kwargs(report, kind, text)
    if said:
        # A value the code passes whole to an API argument of its role is
        # asked as that binding's row is: the chain is its source.
        return publish_answer(
            kind, text, BOUND_SOURCE, report=report, **{**said, "verdict": verdict}
        )
    host = sandbox_host_kwargs(report, kind, text, by_name=True)
    if host:
        # A file, digest, key or mutex the sandbox recorded and attributes to
        # no process of the sample's tree: the judge's indicator for it is
        # asked as the sandbox's row is, never corroborated by that row.
        return publish_answer(kind, text, "sandbox", report=report, **{**host, "verdict": verdict})
    emulated = {**emulation_kwargs(report, kind, text), "verdict": verdict}
    if emulated.get("unattributed"):
        # A value the sandbox attributes no flow of the sample to is the
        # judge's only by its answer to the question that told it so.
        emulated = _the_judge_s_keep(
            report,
            kind,
            _value_key(kind, text),
            {
                **emulated,
                "kept_by": ", ".join(
                    dict.fromkeys(
                        [
                            *(by for by in str(emulated.get("kept_by") or "").split(", ") if by),
                            *(
                                ()
                                if emulated.get("untold")
                                or _JUDGE_KEPT_WHEN_TOLD
                                & set(str(emulated.get("kept_by") or "").split(", "))
                                else ("the judge's indicator",)
                            ),
                        ]
                    )
                ),
            },
        )
    elif emulated.get("in_published_url"):
        # The value is the judge's own: a model kept it, which is what a row
        # the observation alone does not publish waits for.
        kept = [by for by in str(emulated.get("kept_by") or "").split(", ") if by]
        emulated["kept_by"] = ", ".join(dict.fromkeys([*kept, "the judge's indicator"]))
    # The network block's row for the value, found by the one spelling every
    # lookup uses (``value_key``): a judge writing an address or a URL's host
    # in another case is naming the same row, not a value nobody recorded.
    row = (
        _network_index(report).get((kind, _value_key(kind, text)))
        if network is not None and kind in NETWORK_KINDS
        else None
    )
    if kind == "domain" and row is not None:
        return publish_answer(
            "domain",
            text,
            row.source,
            row.reputation,
            corroborating=corroborating,
            report=report,
            **emulated,
        )
    if kind == "ip" and row is not None:
        return publish_answer(
            "ip",
            text,
            row.source,
            row.reputation,
            corroborating=corroborating,
            report=report,
            **emulated,
        )
    if kind == "url" and row is not None:
        return publish_answer(
            "url",
            text,
            row.source or "strings",
            _host_reputation(report, url_host(text)),
            corroborating=corroborating,
            report=report,
            **emulated,
        )
    if kind == "hash":
        hashes = getattr(getattr(report, "identity", None), "hashes", None)
        own = {
            str(getattr(hashes, name, "") or "").strip().lower(): SAMPLE_IDENTITY_ROLE
            for name in ("md5", "sha1", "sha256", "sha512")
        }
        own[str(getattr(hashes, "imphash", "") or "").strip().lower()] = SIMILARITY_ROLE
        own.pop("", None)
        if text.lower() in own:
            return publish_answer(
                "hash",
                text,
                "identity",
                verdict=verdict,
                digest=own[text.lower()],
                report=report,
            )
    reputation = _host_reputation(report, url_host(text)) if kind == "url" else None
    # Asked as the string sweep's, and refused naming the source that holds
    # it: the file's strings when a strings row does, else the tool answers
    # the run's whole-value search found (``tool_sightings``, which the build
    # runs for the judge's values too), else the judge alone, saying what
    # was searched.
    in_strings = any(
        str(getattr(row, "value", "") or "").strip().lower() == text.lower()
        for row in (getattr(getattr(report, "static", None), "interesting_strings", None) or [])
    )
    sourced: dict[str, str] = {}
    if not in_strings:
        seen, searched = listed_value_sightings(report, kind, text)
        sourced["tool_search"] = searched
        if seen:
            sourced["seen_in"] = seen
        else:
            where = _searched_where(searched)
            unread = _field(_field(report, "dynamic"), "indicators_unread") or 0
            unread = unread if kind in HOST_KINDS else 0
            in_part = bool(unread) and indicators_read_in_part(report)
            sourced["judge_only"] = (
                judge_only_reason(
                    where,
                    query_answers(report, kind, text),
                    peers_asked_in(report, kind, text),
                    _answers_not_searched(report),
                    unread,
                    in_part,
                )
                if where == SEARCHED_THE_RUN
                else judge_only_reason(where, unread=unread, read_in_part=in_part)
            )
    return publish_answer(
        kind,
        text,
        "strings",
        reputation,
        corroborating=corroborating,
        # Asked as the string sweep's for its sources, and not the sweep's own
        # value: its shape is not asked.
        judge_s_value=True,
        report=report,
        # The search's own facts win over the emulation record's on a shared key.
        **{**emulated, **mentioned_kwargs(report, kind, text, corroborating), **sourced},
    )


def names_one_value(pattern: str) -> bool:
    """Whether a judge's pattern names one value and no other, as the judge's list always read it.

    The pattern holds exactly one comparison the comparison reader reads
    (:func:`read_comparisons`), a file's name paired with its directory
    counted as one (:func:`_paired_directory`), a registry value's name paired
    with its key too (:func:`_registry_pairs`), and that comparison asserts a
    value (:func:`asserted_values`: an ``=``, or an ``IN`` of one member). So
    ``[file:name = 'x']`` names one value, and so does ``[file:name = 'x' AND
    file:parent_directory_ref.path = 'd']``. A comparison with an unquoted
    number (``file:size > 10``) is no comparison the reader reads, so
    ``[file:name = 'x' AND file:size > 10]`` names one value too. Any second
    comparison it reads makes two, whatever it is: a digest (quoted), a
    ``MATCHES`` or ``LIKE``, a ``!=``, ``<`` or ``>`` on a quoted value, a
    property its object does not have, a second member of an ``IN`` list, or a
    value of another kind, by ``AND`` or by ``OR``: such a pattern names no one
    value. A pattern of one condition alone (``!=``) asserts none.
    """
    comparisons = read_comparisons(pattern)
    paired = _paired_directory(pattern, comparisons) is not None
    paired_values = len(_registry_pairs(pattern, comparisons))
    return len(comparisons) - paired - paired_values == 1 and bool(asserted_values(pattern))


def export_accepts(pattern: str) -> bool:
    """Whether the export accepts a judge's pattern before asking its values.

    No pattern problem (:func:`pattern_problem`), and no comparison of a kind
    the rule answers written as a shape (``MATCHES``, ``LIKE``, a range), which
    the export declines as it does a refused value (:func:`_judge_indicator_unpublished`).
    """
    if pattern_problem(pattern) is not None:
        return False
    return not any(
        _exported_kind(c)[0] and not _endpoint_is_readable(c.operator)
        for c in read_comparisons(pattern)
    )


def judge_values_given_a_row(
    judged: Sequence[tuple[Any, str]], held: Mapping[tuple[str, str], str], report: Any = None
) -> set[tuple[str, str]]:
    """The ``(kind, key)`` of each judge value the judge's naming gives a row.

    ``judged`` is each recorded value with the rule's answer for it
    (:func:`judge_indicator_rows`); ``held`` the answer of every row the table
    already holds. For a value nobody else holds, a row is given where (ii) an
    indicator names it and no other value (:func:`names_one_value`), whether
    or not the export carries it (the judge's statement about the value
    itself, published by the evidence rule), or where (i) the export carries
    an indicator naming it: one it accepts (:func:`export_accepts`) whose
    every value has a published row, one the table holds or one this gives.
    Any other indicator gives none (iii). A value's answer does not depend
    on which rows exist, so whether an indicator is carried is read in one
    pass and needs no fixpoint. A value recorded before the patterns were is
    given its row, as it was.
    """
    answers = {(str(i.kind), _value_key(str(i.kind), i.value)): a for i, a in judged}

    rows = {*held, *answers}

    def _published(key: tuple[str, str]) -> bool:
        # A row the table holds, else the row a carried indicator would give.
        return publishes(held[key]) if key in held else publishes(answers.get(key))

    given: set[tuple[str, str]] = set()
    for item, _answer in judged:
        key = (str(item.kind), _value_key(str(item.kind), item.value))
        named = list(_field(item, "indicator_patterns") or [])
        if not named or any(names_one_value(p) for p in named):
            given.add(key)  # (ii), or a record stored before the patterns were
        elif any(
            export_accepts(p)
            and all(_published(_row_key(v, rows, report)) for v in asserted_values(p))
            for p in named
        ):
            given.add(key)  # (i)
    return given


def judge_indicator_rows(report: Any, corpus: Any = None) -> list[tuple[Any, str]]:
    """Each value the judge's indicators name, with the one rule's answer for it.

    What the IOC table and ``/iocs`` read for a judge value, and what the
    export asks before it carries a judge indicator, so the three surfaces
    read one decision.
    """
    if not getattr(report, "judge_indicators", None):
        return []
    corroborating = _corroborating_values(report, corpus)
    with one_reading(report):
        return [
            (row, judge_value_answer(report, row.kind, row.value, corroborating))
            for row in _judge_items(report)
        ]


# The sample's digests by the table's type: the ones naming its own bytes.
_SAMPLE_IDENTITY_LABELS = frozenset(label for label, _field_name in SAMPLE_IDENTITY_DIGESTS)


def sample_digest_role(label: str) -> str:
    """The role of one of the sample's own digests, by the table's type for it."""
    return SAMPLE_IDENTITY_ROLE if label in _SAMPLE_IDENTITY_LABELS else SIMILARITY_ROLE


def row_pattern(row: Any, report: Any = None) -> str | None:
    """The STIX pattern one row of the IOC table is matched by, or ``None`` for a kind with none.

    A digest is named by its length (a tool that recorded one without its
    algorithm is not taken at the label), and the sample's own by the table's
    type for it; every other kind by :func:`indicator_pattern`, a registry
    value split where ``report``'s record of it, its registry channel's or a
    recorded command's, says its name begins.
    """
    kind = str(_field(row, "kind") or "")
    value = str(_field(row, "value") or "").strip()
    if kind == "hash":
        label = str(_field(row, "type") or "")
        if str(_field(row, "source") or "") == "identity":
            return hash_pattern(label, value)
        return hash_pattern(digest_label(value) or "", value)
    if kind != "registry_value":
        return indicator_pattern(kind, value)
    from malspark.reporting.stated_host_values import written_name

    named = _recorded_value(report, value)
    name = named.name if named is not None else written_name(report, value)
    return indicator_pattern(kind, value, value_name=name)


def _row_is_suspicious(row: Any, report: Any) -> bool:
    """Whether the run flagged the row's value, as the network block records it.

    A URL is flagged by being one, and the host of a published URL is flagged
    with it; a domain or an address is flagged when its network row is.
    """
    kind = str(_field(row, "kind") or "")
    if kind == "url":
        return True
    if kind not in ("domain", "ip"):
        return False
    key = _value_key(kind, _field(row, "value"))
    listed = _network_index(report).get((kind, key))
    if listed is not None:
        return bool(_field(listed, "is_suspicious"))
    return kind == "domain" and key in published_url_hosts(report)


def table_row_record(
    row: Any, report: Any, table_published: frozenset[tuple[str, str]] | None = None
) -> tuple[str, str | None]:
    """``(role, indicator_type)`` of one row of the IOC table, from its publish answer.

    The sample's own digests are ``sample_identity`` or ``similarity``, typed
    by the verdict's table (``schemas.judgement.PUBLICATION_BY_VERDICT``) when
    published. Any other published row an export has an object for, and that
    is not listed only (a generic name), is an ``indicator``: typed as the
    platform types an indicator it mints (:func:`minted_indicator_type`), or,
    for a value the judge's own indicator exports (the judge's row, and a host
    row the judge's indicator names), as the judge typed it (``None`` where a
    report stored no type). Every other row is ``listed``. Every surface reads
    these two from the row and asks the rule nothing of its own.
    """
    published = publishes(_field(row, "published"))
    if str(_field(row, "source") or "") == "identity":
        role = sample_digest_role(str(_field(row, "type") or ""))
        if not published:
            return role, None
        publication = publication_for(stated_verdict(report))
        if role == SAMPLE_IDENTITY_ROLE:
            return role, publication.sample_digests
        return role, publication.similarity_digests
    if not published or listed_only(_field(row, "published")) or row_pattern(row) is None:
        return LISTED_ROLE, None
    # The table's published values, which decide which judge indicators the
    # export carries: given by the caller that holds the whole table.
    _carried, judged = _carried_judge_record(row, report, table_published or frozenset())
    if str(_field(row, "source") or "") == "judge":
        # The judge's own indicator carries it, under the judge's type; one the
        # export declines leaves it with no object and no type: the platform
        # mints none for a judge's row.
        return INDICATOR_ROLE, judged
    if _host_row(row) and judged:
        # A host value the judge's own indicator names, where the export carries
        # it, is exported as that indicator, under the judge's type
        # (``ExtendedSTIXRenderer._render``).
        return INDICATOR_ROLE, judged
    if _lifted_by_the_judge(row, report):
        # A path the sweep read whose shape the judge's naming lifted: the
        # judge's indicator, where the export carries it, is its export.
        return INDICATOR_ROLE, judged
    # The stated verdict, as the sample's own type reads it: a report never
    # claims more about a host than about its sample.
    return INDICATOR_ROLE, minted_indicator_type(
        stated_verdict(report), suspicious=_row_is_suspicious(row, report)
    )


def published_keys(rows: Iterable[Any]) -> frozenset[tuple[str, str]]:
    """The ``(kind, key)`` of every row of the IOC table that publishes."""
    return frozenset(
        (
            str(_field(row, "kind") or ""),
            _value_key(str(_field(row, "kind") or ""), _field(row, "value")),
        )
        for row in rows
        if publishes(_field(row, "published"))
    )


def _carried_judge_record(
    row: Any, report: Any, published: frozenset[tuple[str, str]]
) -> tuple[bool, str | None]:
    """Whether the export carries a judge indicator naming the row's value, and its type.

    The export carries a judge indicator only when every value it names has a
    published row (:func:`_judge_indicator_unpublished`); one it declines lends
    its type to nothing. A report stored before the patterns were recorded holds
    no pattern to ask: its judge's indicators are read as carried, with the
    first type recorded, as such a report was exported.
    """
    kind = str(_field(row, "kind") or "")
    key = _value_key(kind, _field(row, "value"))
    for item in _judge_items(report):
        if (
            str(_field(item, "kind") or "") != kind
            or _value_key(kind, _field(item, "value")) != key
        ):
            continue
        patterns = list(_field(item, "indicator_patterns") or [])
        types = [str(t) for t in _field(item, "indicator_types") or []]
        if not patterns:
            return True, (types[0] if types else None)
        for pattern, claimed in zip(patterns, types, strict=False):
            if export_accepts(pattern) and all(
                _row_key(v, published, report) in published for v in asserted_values(pattern)
            ):
                return True, (claimed or None)
    return False, None


def carried_judge_type(row: Any, report: Any, published: frozenset[tuple[str, str]]) -> str | None:
    """The type of the first judge indicator naming the row's value the export carries, or None."""
    return _carried_judge_record(row, report, published)[1]


# What one comparison of an exported pattern names, as the IOC table's kind.
# The inverse of :func:`indicator_pattern` for the kinds it writes, plus the
# digests a hash indicator compares.
_EXPORTED_KINDS: dict[tuple[str, str], str] = {
    ("domain-name", "value"): "domain",
    ("ipv4-addr", "value"): "ip",
    ("ipv6-addr", "value"): "ip",
    ("url", "value"): "url",
    ("email-addr", "value"): "email",
    ("file", "name"): "path",
    # A file's directory is a path too: one :func:`indicator_pattern` pairs
    # with its file's name reads as that file (:func:`_compared_values`), any
    # other is asked the rule as the path it names.
    ("file", "parent_directory_ref.path"): "path",
    ("windows-registry-key", "key"): "registry",
    # A value's name reads as the value under its key (:func:`_compared_values`).
    ("windows-registry-key", "values[*].name"): "registry_value",
    ("directory", "path"): "folder",
    ("mutex", "name"): "mutex",
    ("process", "command_line"): "command",
    ("network-traffic", _USER_AGENT_PATH.lower()): "user_agent",
}


@dataclass(frozen=True)
class ExportedValue:
    """One value an exported indicator compares: its kind, the value, and a hash's algorithm."""

    kind: str
    value: str
    algorithm: str = ""
    # Where a bundle's indicators were read: the pattern of each indicator naming
    # it, in the bundle's order, and the first type each claims, index for index.
    indicator_patterns: tuple[str, ...] = ()
    indicator_types: tuple[str, ...] = ()


def pattern_values(pattern: str) -> list[ExportedValue]:
    """The values a pattern compares with ``=``, each typed as the IOC table types it.

    A comparison over a path the table has no kind for is not returned.
    """
    return _compared_values(pattern, lambda operator: operator == "=")


def asserted_values(pattern: str) -> list[ExportedValue]:
    """What a pattern asserts: the operand of each ``=`` and each member of an ``IN`` list.

    The one reading of the values an indicator names, read by the judge's
    record (:func:`exported_indicator_values`), the export's lookup of a judge
    indicator, the rows the judge's naming gives, the keep, the lifting of the
    shape question and the types. The operand of any other comparison
    (``!=``, ``<``, ``>``, ``LIKE``, ``MATCHES``) is a condition, not a value
    the indicator names: it gets no row, is asked nothing, and neither
    carries nor blocks an indicator.
    """
    return _compared_values(pattern, lambda operator: operator == "=" or operator.startswith("in"))


def rule_values(pattern: str) -> list[ExportedValue]:
    """Every value a pattern names over a kind the rule answers, whatever the operator.

    Every quoted operand of an operator that compares with a value — ``=``,
    ``!=``, ``<``, ``>``, ``<=``, ``>=`` and each member of ``IN`` — and never
    a shape (``LIKE``, ``MATCHES``, ``ISSUBSET``, ``ISSUPERSET``). What an
    indicator asserts is :func:`asserted_values`; this tells an indicator of
    conditions alone, which asserts none, from one that compares nothing the
    rule answers, and is what the judge's question lists.
    """
    return _compared_values(pattern, _endpoint_is_readable)


def _compared_values(pattern: str, asked: Any) -> list[ExportedValue]:
    """The typed values of the comparisons whose operator ``asked`` keeps.

    A file named with its directory (:func:`indicator_pattern`) is one path:
    the ``file:name`` of a pattern :func:`_paired_directory` pairs reads as
    the directory joined to it. A ``file:parent_directory_ref.path`` it does
    not pair is a path value of its own, asked the rule apart.
    """
    comparisons = read_comparisons(str(pattern or ""))
    directory = _paired_directory(pattern, comparisons)
    pairs = _registry_pairs(pattern, comparisons)
    keys_paired = set(pairs.values())
    found: list[ExportedValue] = []
    for at, comparison in enumerate(comparisons):
        if not comparison.readable or not asked(comparison.operator):
            continue
        value = comparison.literal.strip()
        kind, algorithm = _exported_kind(comparison)
        if kind == "domain" and address_as_a_host(value):
            # An address the judge wrote as a domain names that address.
            kind, value = "ip", address_as_a_host(value)
        elif kind == "domain":
            value = without_port(value)
        if (comparison.object_type, comparison.prop) == _PARENT_PATH:
            kind = "" if directory is not None else kind
        elif kind == "path" and directory is not None:
            value = joined_path(directory, comparison.literal).strip()
        elif kind == "registry" and at in keys_paired:
            kind = ""
        elif kind == "registry_value":
            if at not in pairs:
                kind = ""
            else:
                key = comparisons[pairs[at]].literal
                value = registry_value_path(key, comparison.literal)
        if kind and value:
            found.append(ExportedValue(kind=kind, value=value, algorithm=algorithm))
    return found


# The two properties a registry value is named by: its key and its own name.
_REGISTRY_KEY_PATH = "windows-registry-key:key"
_VALUE_NAME_PATH = "windows-registry-key:values[*].name"
# What makes a pattern more than one conjunction of comparisons: an ``OR``, a
# ``NOT``, a sequence or a temporal qualifier (read outside the quotes).
_NOT_ONE_CONJUNCTION_RE = re.compile(
    r"\b(?:or|not|followedby|within|start|stop|repeats)\b", re.IGNORECASE
)
_QUOTED_RE = re.compile(r"'(?:\\.|[^'\\])*'")


def _paired_directory(pattern: str, comparisons: list[Any]) -> str | None:
    """The directory a pattern names its one file in, or ``None`` when it pairs none.

    Paired only as :func:`indicator_pattern` writes them: one ``file:name``
    and one ``file:parent_directory_ref.path``, both ``=``, both readable, in
    the same observation expression, in a pattern joined by ``AND`` alone
    (no ``OR``, ``NOT``, sequence or qualifier). Anything else is two values,
    each asked the publish rule.
    """
    names = [c for c in comparisons if (c.object_type, c.prop) == ("file", "name")]
    folders = [c for c in comparisons if (c.object_type, c.prop) == _PARENT_PATH]
    if len(names) != 1 or len(folders) != 1:
        return None
    name, folder = names[0], folders[0]
    if not (name.readable and folder.readable):
        return None
    if name.operator != "=" or folder.operator != "=" or name.observation != folder.observation:
        return None
    if _NOT_ONE_CONJUNCTION_RE.search(_QUOTED_RE.sub("''", str(pattern or ""))):
        return None
    return str(folder.literal)


def _registry_pairs(pattern: str, comparisons: list[Any]) -> dict[int, int]:
    """``{place of a value's name: place of its key}`` for each registry value a pattern names.

    A ``windows-registry-key:key`` and the ``values[*].name`` right after it,
    joined by ``AND`` alone as :func:`indicator_pattern` writes them, whatever
    the rest of the pattern joins the two to; and one key and one name in a
    pattern joined by ``AND`` alone (one object, as STIX reads comparisons
    joined by ``AND`` in one bracket), in either order. Both ``=`` and
    readable. A value's name alone names nothing the table holds.
    """
    asks = [
        comparison.path if comparison.readable and comparison.operator == "=" else ""
        for comparison in comparisons
    ]
    pairs = {
        at: at - 1
        for at in range(1, len(asks))
        if asks[at] == _VALUE_NAME_PATH
        and asks[at - 1] == _REGISTRY_KEY_PATH
        and comparisons[at].joined_by_and
    }
    if pairs:
        return pairs
    keys = [at for at, one in enumerate(comparisons) if one.path == _REGISTRY_KEY_PATH]
    names = [at for at, one in enumerate(comparisons) if one.path == _VALUE_NAME_PATH]
    if len(keys) != 1 or len(names) != 1 or not (asks[keys[0]] and asks[names[0]]):
        return {}
    if comparisons[keys[0]].observation != comparisons[names[0]].observation:
        return {}
    if _NOT_ONE_CONJUNCTION_RE.search(_QUOTED_RE.sub("''", str(pattern or ""))):
        return {}
    return {names[0]: keys[0]}


def shape_is_asked_the_rule(comparison: Any) -> bool:
    """Whether a comparison is over an endpoint or a kind the one publish rule answers for.

    The two places a shape (``LIKE``, ``MATCHES``) is declined from the export:
    the host question's paths and the IOC table's kinds.
    """
    if _exported_kind(comparison)[0]:
        return True
    return bool(_checked_kind(comparison.object_type, comparison.prop))


def _exported_kind(comparison: Any) -> tuple[str, str]:
    """The IOC table's kind for a comparison's path, and a digest's algorithm; ``("", "")``."""
    digest = _ANY_HASH_PROPERTY_RE.match(comparison.prop)
    if comparison.object_type == "file" and digest:
        return "hash", digest.group(2).upper()
    return _EXPORTED_KINDS.get((comparison.object_type, comparison.prop), ""), ""


def exported_indicator_values(bundle: Any) -> list[ExportedValue]:
    """Every value of every indicator of a bundle the export would carry, once each.

    The one reader of the judge's values: the report builder stores what it
    reads of the judge's own bundle (``MalwareReport.judge_indicators``). Each
    value the indicator asserts (:func:`asserted_values`), whatever the
    pattern's shape (one comparison, several joined, a value beside a digest)
    and whether or not the export accepts the pattern, with the pattern of
    every indicator naming it and the first type each claims. Two facts are
    read off it. The judge NAMES every value it holds: naming keeps a sandbox
    row and lifts the shape question of a row of the string sweep. The export
    CARRIES an indicator with no pattern problem (:func:`pattern_problem`)
    whose every value has a published row: only such an indicator is exported
    and lends its type (:func:`carried_judge_type`); a declined one lends
    nothing, whichever order it comes in. Which values nobody else holds get a
    row is :func:`judge_values_given_a_row`'s. It decides nothing.
    """
    objects = (bundle or {}).get("objects") if isinstance(bundle, dict) else None
    found: dict[tuple[str, str], ExportedValue] = {}
    for obj in objects or []:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pattern = str(obj.get("pattern") or "")
        claimed = next((str(t) for t in obj.get("indicator_types") or [] if t), "")
        for value in asserted_values(pattern):
            key = (value.kind, indicator_fingerprint(value.kind, value.value)[1])
            held = found.get(key, value)
            if pattern in held.indicator_patterns:
                continue
            found[key] = dataclasses.replace(
                held,
                indicator_patterns=(*held.indicator_patterns, pattern),
                indicator_types=(*held.indicator_types, claimed),
            )
    return list(found.values())


# Who records a host row the export carries from the IOC table (step 6.7), and
# the kinds it has a pattern for. The string rows and the network block have
# their own steps; the judge's values are its own indicators.
# A value the code passes whole to an API argument (``call_bindings``) is a
# row of the same step, a user agent among them.
# A value the analysis states and code checked (``stated_host_values``) is one
# too, under its own source.
_OBSERVED_HOST_SOURCES = frozenset(
    {"sandbox", "persistence", "static", BOUND_SOURCE, ANALYSIS_STATED_SOURCE}
)
_OBSERVED_HOST_KINDS = frozenset(
    {"hash", "path", "registry", "registry_value", "folder", "mutex", "user_agent"}
)


def _published_of_role(rows: Sequence[Any], role: str) -> list[Any]:
    """The published rows of one of the sample's digest roles that an export carries, in order."""
    return [
        row for row in rows if row.role == role and row.indicator_type and publishes(row.published)
    ]


def _digests_pattern(rows: Sequence[Any]) -> str:
    """The digests ``rows`` name as one observation of one file, joined by ``OR``."""
    comparisons = [
        comparison
        for row in rows
        if (comparison := hash_comparison(str(row.type or ""), str(row.value or "").strip()))
    ]
    return f"[{' OR '.join(comparisons)}]"


def similarity_description(rows: Sequence[Any]) -> str:
    """The description of the indicator of the sample's similarity digests, from the digests
    its pattern compares (:func:`_digests_pattern`).

    An import table's digest also matches files that share the sample's imports, a fuzzy
    digest files that share most of its bytes; each kind is named only where the pattern
    holds a digest of it. ``""`` where it holds none.
    """
    kinds = [
        label
        for row in rows
        if hash_comparison(label := str(row.type or ""), str(row.value or "").strip())
    ]
    imports = [k for k in kinds if k.lower() == "imphash"]
    fuzzy = [k for k in kinds if k.lower() != "imphash"]
    named: list[str] = []
    matches: list[str] = []
    for held, what, shared in (
        (imports, "import-table digest", "its imports"),
        (fuzzy, "similarity digest", "most of its bytes"),
    ):
        if held:
            plural = "s" if len(held) > 1 else ""
            named.append(f"{what}{plural} ({', '.join(dict.fromkeys(held))})")
            matches.append(shared)
    if not named:
        return ""
    return (
        f"The sample's {' and '.join(named)}; {'it' if len(kinds) == 1 else 'each'} also "
        f"matches files that share {' or '.join(matches)}."
    )


def _host_row(row: Any) -> bool:
    """Whether a row is a host value a sandbox, a record or the analysis recorded.

    Such a row is written after the judge's own indicators, once
    (``ExtendedSTIXRenderer._render``); every other row before them.
    """
    return (
        str(row.source or "") in _OBSERVED_HOST_SOURCES
        and str(row.kind or "") in _OBSERVED_HOST_KINDS
    )


def _lifted_by_the_judge(row: Any, report: Any) -> bool:
    """Whether a path the string sweep read is published only because the judge names it.

    Its shape is not that of a file the sample uses (:func:`_string_path_shape`),
    and the judge's indicator names the same kind and value, which lifts the
    question (``judge_s_value``). The platform mints no indicator for such a row,
    as the string step never did: the judge's own is its export.
    """
    if str(_field(row, "kind") or "") != "path" or not _from_the_strings(_field(row, "source")):
        return False
    if not _string_path_shape(str(_field(row, "value") or "")):
        return False
    key = str(_field(row, "value") or "").strip().lower()
    return any(
        str(_field(item, "kind") or "") == "path"
        and str(_field(item, "value") or "").strip().lower() == key
        for item in _field(report, "judge_indicators") or []
    )


# The order the network rows are written in: addresses, URLs, the network
# block's names, then the names the network block has no row for (the host of
# a published URL), then every other row.
_NETWORK_ORDER = {"ip": 0, "url": 1, "domain": 2}


def _row_order(row: Any, report: Any) -> int:
    kind = str(row.kind or "")
    listed = _network_index(report).get((kind, _value_key(kind, row.value)))
    if kind in _NETWORK_ORDER and listed is not None:
        return _NETWORK_ORDER[kind]
    if kind == "domain":
        return 3
    return 4


def _row_indicator_name(row: Any, report: Any) -> str:
    """The name of the indicator for one row: the network block's word, else the row's own.

    A name is a ``Domain`` whoever recorded it: the network block's, or the
    host of a published URL, which the network block has no row for.
    """
    kind = str(row.kind or "")
    value = str(row.value or "").strip()
    key = _value_key(kind, value)
    listed = _network_index(report).get((kind, key)) if kind in NETWORK_KINDS else None
    if kind == "domain":
        return f"Domain {value}"
    if kind == "ip" and listed is not None:
        return f"IP {value}"
    if kind == "url" and listed is not None:
        return f"URL {value[:48]}"
    if _from_the_strings(row.source):
        return f"{kind} {value[:32]}"
    return f"{row.type} {value[:32]}"


def _row_description(row: Any, report: Any) -> str | None:
    """What a network name's indicator says beside the reason the rule gave.

    The network block's own reason for a name, and the rule's reason after it
    for a name the string sweep read; the reason itself follows on every
    indicator (:func:`_with_the_publish_reason`). ``None`` for any other row.
    """
    if str(row.kind or "") != "domain":
        return None
    listed = _network_index(report).get(("domain", _value_key("domain", row.value)))
    if listed is None:
        return None
    answer = str(row.published or "")
    admitted = answer.split(":", 1)[1].strip() if ":" in answer else ""
    source = str(_field(listed, "source") or "")
    return (
        "; ".join(
            part
            for part in (_field(listed, "reason"), admitted if source == "strings" else None)
            if part
        )
        or None
    )


def _unpublishable_endpoints(report: Any, rows: Sequence[Any]) -> list[Declined]:
    """A decline for each observed URL and name of the network block no row publishes.

    Only one whose host fails the host test, with that test's reason: the
    report's network block keeps the row with the source that saw it.
    """
    network = getattr(report, "network", None)
    if network is None:
        return []
    published = {
        (str(row.kind or ""), _value_key(str(row.kind or ""), row.value))
        for row in rows
        if publishes(row.published)
    }
    out: list[Declined] = []
    for url in network.urls:
        if ("url", _value_key("url", url.url)) in published:
            continue
        if _observed(url.source) and url_failure(url.url):
            out.append(
                Declined(
                    UNPUBLISHABLE_ENDPOINT_CODE,
                    impossible_host_sentence(url.url, "the report's network block"),
                    by=url.source,
                )
            )
    for domain in network.domains:
        if ("domain", _value_key("domain", domain.fqdn)) in published:
            continue
        if _observed(domain.source) and not host_is_public(domain.fqdn):
            out.append(
                Declined(
                    UNPUBLISHABLE_ENDPOINT_CODE,
                    unpublishable_domain_sentence(domain.fqdn),
                    by=domain.source,
                )
            )
    return out


def _row_indicators(
    rows: Sequence[Any], report: Any
) -> tuple[list[Indicator], list[tuple[Any, Indicator]]]:
    """An indicator for each published ``indicator`` row of the IOC table the platform mints.

    Pattern (:func:`row_pattern`) and type (``indicator_type``) are the row's.
    The first list is written before the judge's own indicators, the network
    rows first in the network block's order; the second, each with its row,
    after them (:func:`_host_row`). A row only the judge's indicator records
    (source ``judge``) is the judge's to write: its own indicator carries it,
    and where the export declines it there is no object (the stated case).
    """
    early: list[tuple[int, int, Indicator]] = []
    late: list[tuple[Any, Indicator]] = []
    for position, row in enumerate(rows):
        if (
            row.role != INDICATOR_ROLE
            or not row.indicator_type
            or not publishes(row.published)
            or row.source == "judge"
            or _lifted_by_the_judge(row, report)
        ):
            continue
        pattern = row_pattern(row, report)
        if pattern is None:
            continue
        made = Indicator(
            name=_row_indicator_name(row, report),
            pattern=pattern,
            pattern_type="stix",
            indicator_types=[str(row.indicator_type)],
            description=_row_description(row, report),
        )
        if _host_row(row):
            late.append((row, made))
        else:
            early.append((_row_order(row, report), position, made))
    early.sort(key=lambda item: (item[0], item[1]))
    return [made for _rank, _position, made in early], late


# Where a second source for a string row is looked for. A section built from
# an analyst's own artefact or finding (``ledger_report.ANALYST_SECTION_SOURCES``)
# is a claim; the ledger entries it cites are what the claim stands on, and only
# an entry that observed the sample or recovered the value can hold a value up
# (``tool_kinds.second_source_standing``). The string sweep's own output, and
# every other reading of the file's bytes, is the thing being corroborated,
# and reading it would let every string corroborate itself.

# The tools whose output *is* the string sweep, by their declared kinds
# (``CONSUMER_KINDS``). An analyst quoting one of these in a finding has quoted
# the sweep's own table back, which is one source said twice.
_STRING_SWEEP_TOOLS = "stix_renderer._STRING_SWEEP_TOOLS"

# The reason a string row is published on a second source, on every surface.
SECOND_SOURCE = "a second source in this run records it"
# How much of the token a value was cut out of a refusal quotes: what the
# record keeps of it (``tools.strings.CUT_QUOTED``).
_CUT_QUOTED = CUT_QUOTED
# Why a value the sweep took out of a longer token is refused, as a refusal's
# first clause says it: true of a fragment and of a whole path after ``NAME=``
# alike, which the token's characters do not tell apart.
CUT_REASON = "it stands inside a longer string in the file, so it is not known to be a whole value"


def _quoted_token(token: str) -> str:
    """The token a value was cut out of, as a refusal quotes it, bounded."""
    held = token.removesuffix("…")
    return held if len(held) <= _CUT_QUOTED and held == token else held[:_CUT_QUOTED] + "…"


def _sweeps_the_strings(row: Any, named: str) -> bool:
    """Whether an entry is the string sweep's (``tool_kinds.sweeps_the_strings``)."""
    return tool_kinds.sweeps_the_strings(row, named.removeprefix("tool:"))


def _section_text(section: Any) -> list[str]:
    """Everything one evidence section prints, as plain strings."""
    parts = [str(getattr(section, "text", "") or "")]
    parts.extend(str(item) for item in (getattr(section, "items", None) or []))
    for row in getattr(section, "rows", None) or []:
        parts.extend(str(cell) for cell in row)
    return parts


@dataclass(frozen=True)
class SecondSources:
    """What this run recorded that could confirm a value taken from the file's text.

    Built once per render (:func:`corroborating_values`) from the report
    alone, lowercased, and asked by :func:`second_source` and nothing else, so
    the IOC table, the feed and the export decide from one record.
    ``observed`` is the text of an observation independent of the file's
    text: what a sandbox watched, what a persistence mechanism names, and, on
    a report stored before the build recorded its entries, every section of
    an entry an analyst cites whose kind observes or recovers. ``reads`` is
    the build's record, entry by entry (``MalwareReport.second_source_reads``):
    each entry's id, tool, standing, whether an analyst section cites it, and
    the asked values it holds whole. ``swept`` holds each value a row of the
    string sweep holds (``static.interesting_strings``), with the tool and the
    entry of each such row that records its entry (``StringIOC.entry``): the
    source a refusal names. ``undeclared`` holds each cited section of a tool
    that declares no kind, by tool, which confirms as an observation does and
    is named. ``rereads`` and ``uncited`` hold, by tool, the text of the sections that
    confirm nothing — a cited reading of the file's bytes, and a section that
    prints a cited entry's answer beside one no claim cites — so a refusal can
    name them. ``cut`` maps each value the sweep cut out of a longer token to
    that token. ``launch_echoes`` holds each read of a further detonation
    whose answer holds asked values only where it states its launch text,
    which confirms nothing, so a refusal can name it. ``recovered`` holds each
    value the run's recovery record
    (:func:`emulation_from_ledger`) says a cited entry recovered: the record
    names the entry value by value, where a section prints several as one.
    """

    observed: str = ""
    reads: tuple[tuple[str, str, str, bool, frozenset[str]], ...] = ()
    undeclared: tuple[tuple[str, str], ...] = ()
    rereads: tuple[tuple[str, str], ...] = ()
    uncited: tuple[tuple[str, str], ...] = ()
    cut: Mapping[str, str] = dataclasses.field(default_factory=dict)
    recovered: frozenset[str] = frozenset()
    swept: Mapping[str, tuple[tuple[str, str], ...]] = dataclasses.field(default_factory=dict)
    # Each read of a further detonation that holds asked values whole only
    # where it states that detonation's launch text, which holds nothing
    # (``launch_echo.launch_echoed``): its entry, tool, detonation, whether an
    # analyst section cites it, and those values. A refusal names it.
    launch_echoes: tuple[tuple[str, str, str, bool, frozenset[str]], ...] = ()
    # What records that confirm nothing hold, so a refusal can name them: each
    # text of the sandbox's records, by what it is (:data:`LEFT_OUT`) and which
    # record; and each entry's values, by entry, tool and what holds them.
    mentions: tuple[tuple[str, str, str], ...] = ()
    only_in: tuple[tuple[str, str, str, frozenset[str]], ...] = ()

    def __contains__(self, text: object) -> bool:
        """Whether any text that can confirm a value holds ``text``, as a plain search."""
        needle = str(text).lower()
        return (
            needle in self.observed
            or any(needle in held for _t, held in self.undeclared)
            or any(
                needle in value
                for _e, _t, standing, cited, holds in self.reads
                if cited and standing != tool_kinds.REREADS
                for value in holds
            )
        )


def _as_record(corroborating: Any) -> SecondSources:
    """A caller's second-source record; a plain text is an observation's, as it always was."""
    if isinstance(corroborating, SecondSources):
        return corroborating
    return SecondSources(observed=str(corroborating or "").lower())


def second_source(value: Any, corroborating: Any, *, path: bool = False) -> str:
    """:data:`SECOND_SOURCE` when an independent observation holds this value whole, else ``""``.

    The one test of a value taken from the file's text (a string row, a value
    asked as the sweep's) against the run's record (:class:`SecondSources`):

    * an observation — the sandbox's or persistence's record, a cited entry
      whose kind watched the sample or recovered the value — holding it whole
      confirms it, a value the sweep cut out of a longer token too where the
      observation holds it as a whole token of its own (:func:`whole_as_held`):
      what the sample did outranks how its file spells the value;
    * a cited entry of a tool that declares no kind confirms it as an
      observing tool's does: a tool never declared is used at full strength,
      and the reason names it, so an operator sees what it confirmed and can
      declare it;
    * nothing else does — another reading of the same bytes, or an entry no
      claim cites.

    A value asked as a ``path`` is held only as a whole path (:func:`whole_as_held`):
    a text holding it only as the leading directory of a longer path does not
    hold it. The build's record of each entry reads it the same way
    (:func:`second_source_reads`).
    """
    record = _as_record(corroborating)
    text = str(value or "").strip()
    low = text.lower()
    if not text:
        return ""
    cut = low in record.cut
    # A registry key is one key under each name of its hive.
    spellings = hive_spellings(text)
    if (
        any(whole_as_held(one, record.observed, cut, path=path) for one in spellings)
        or low.rstrip(".") in record.recovered
    ):
        return SECOND_SOURCE
    held = [
        (tool, standing)
        for _entry, tool, standing, cited, holds in record.reads
        if cited and any(one.lower() in holds for one in spellings)
    ]
    if any(standing == tool_kinds.OBSERVES for _tool, standing in held):
        return SECOND_SOURCE
    undeclared = list(
        dict.fromkeys(
            [
                *(tool for tool, standing in held if standing == tool_kinds.UNDECLARED),
                *(
                    tool
                    for tool, part in record.undeclared
                    if whole_as_held(text, part, cut, path=path)
                ),
            ]
        )
    )
    if undeclared:
        records = "records" if len(undeclared) == 1 else "record"
        return (
            f"{SECOND_SOURCE}; {_tools_said(undeclared)} {records} it and "
            f"{_declares(undeclared)} {_NO_KIND}"
        )
    return ""


# How a reason says a value is confirmed only by tools that declare no kind.
_NO_KIND = "no kind"


def confirmed_only_by_undeclared(answer: Any) -> bool:
    """Whether a publish answer stands only on cited entries of tools that declare no kind.

    The one place such an answer is recognised: the run's record counts these
    values (``builder``), so an operator sees what an undeclared tool confirmed.
    """
    said = str(answer or "")
    return said.startswith(f"yes: {SECOND_SOURCE}; ") and said.endswith(f" {_NO_KIND}")


def whole_as_held(value: str, text: str, cut: bool, *, path: bool = False) -> bool:
    """Whether ``text`` holds ``value`` whole: as :func:`whole_value_in` finds a value.

    A value the string sweep cut out of a longer token (``cut``) is held
    whole only where one of its places in ``text`` is also a whole token by
    the sweep's own token test (``tools.strings.token_cuts``): a fragment an
    observation also holds only inside a longer token stays a fragment. A
    ``path`` is held only as a whole path (:func:`whole_path_in`), never as
    the leading directory of a longer one.
    """
    if not cut:
        return whole_path_in(value, text) if path else whole_value_in(value, text)
    from malspark.tools.strings import stands_as_a_token

    starts = whole_path_starts if path else whole_value_starts
    return stands_as_a_token(value, text, starts(value.lower(), text))


def second_source_refusal(
    value: Any, corroborating: Any, *, network: bool = False, path: bool = False
) -> str:
    """Which holders an analyst section cites hold a value the rule did not publish, in words.

    ``""`` for no such holder: :func:`second_source_refusal_parts`, joined.
    """
    return "; ".join(second_source_refusal_parts(value, corroborating, network=network, path=path))


# How a cited read of a further detonation holding a value only in its launch
# text is said (``launch_echo.launch_echoed``).
LAUNCH_ECHO_HOLDS = (
    "{holders} {verb} it only in the launch text of detonation {number}, which the request "
    "for that detonation supplied"
)


# How a holder clause says a citation, as the rule's lookup reads one
# (:func:`_cited_entries`: the entries an analyst section cites).
_CITED = "an analyst section cites"
# Why a cited holder of a kind that confirms nothing does not count: the publish
# rule's standing for its kind (``tool_kinds.second_source_standing``). Printed on
# a row of a kind other than a domain, an address or a URL only.
_CONFIRMS_NOTHING = "the publish rule counts as confirming nothing"
# Why no cited holder counts on a network row: the publish rule reads the row's
# source, a recovery and a reputation record, and asks no holder's kind.
_NETWORK_RULE_DOES_NOT_ASK = "the publish rule does not ask which entries hold a network value"


def second_source_refusal_parts(
    value: Any, corroborating: Any, *, network: bool = False, path: bool = False
) -> tuple[str, ...]:
    """:func:`second_source_refusal`'s clauses, each whole: the cut reason and the string as
    the record keeps it, or each holder an analyst section cites; ``()`` for none.

    Each clause names what the run's record (:class:`SecondSources`) holds and
    why it does not count, read off the record it names: a cited entry of a
    kind that confirms nothing, by tool and entry id; on a report stored
    before the per-entry record, a cited section of such a kind, by tool; and
    a section that holds a cited entry beside one no analyst section cites;
    and a cited read of a further detonation that holds it only where it
    states that detonation's launch text (:data:`LAUNCH_ECHO_HOLDS`), by
    detonation; and each holder that does not confirm it
    (:func:`_only_mentioned`: a record that only mentions it, an entry no
    claim cites), but not on a network row. On a ``network`` row
    no holder's kind is asked: every cited entry (of whatever kind), every
    cited section and the section beside an uncited entry is named with
    :data:`_NETWORK_RULE_DOES_NOT_ASK`, never with a kind's standing, and an
    entry no analyst section cites is not named. A section holds a ``path`` value
    only as a whole path (:func:`whole_path_in`), never as the leading
    directory of a longer one, as the rule reads it.
    """
    record = _as_record(corroborating)
    text = str(value or "").strip()
    low = text.lower()
    token = record.cut.get(low, "")
    if token:
        # The reason first, the token, as the record keeps it, after it.
        return (CUT_REASON, f'the string reads "{_quoted_token(token)}"')

    def holders(held: tuple[tuple[str, str], ...]) -> list[str]:
        holds_it = whole_path_in if path else whole_value_in
        return list(dict.fromkeys(tool for tool, part in held if holds_it(text, part)))

    def cited_entries(standings: tuple[str, ...]) -> list[tuple[str, str]]:
        return [
            (tool, entry)
            for entry, tool, standing, cited, holds in record.reads
            if standing in standings and cited and low in holds
        ]

    def entries_said(held: list[tuple[str, str]]) -> str:
        by_tool: dict[str, list[str]] = {}
        for tool, entry in held:
            if entry not in by_tool.setdefault(tool, []):
                by_tool[tool].append(entry)
        return _tools_said([f"{tool} ({', '.join(ids)})" for tool, ids in by_tool.items()])

    def holds(held: list[tuple[str, str]]) -> str:
        one = len({entry for _tool, entry in held}) == 1
        return f"{'holds' if one else 'hold'} it in {'an entry' if one else 'entries'} {_CITED}"

    def prints(tools: list[str]) -> str:
        return f"{_tools_said(tools)} {'prints' if len(tools) == 1 else 'print'} it in a section"

    def why(tools: int) -> str:
        if network:
            return f"and {_NETWORK_RULE_DOES_NOT_ASK}"
        return f"of {'a kind' if tools == 1 else 'kinds'} {_CONFIRMS_NOTHING}"

    said: list[str] = []
    standings: tuple[str, ...] = (tool_kinds.REREADS,)
    if network:
        standings += (tool_kinds.OBSERVES, tool_kinds.UNDECLARED)
    entries = cited_entries(standings)
    if entries:
        tools = len({tool for tool, _entry in entries})
        said.append(f"{entries_said(entries)} {holds(entries)}, {why(tools)}")
    sections = holders(record.rereads)
    if sections:
        said.append(f"{prints(sections)} holding an entry {_CITED}, {why(len(sections))}")
    beside = holders(record.uncited)
    if beside:
        clause = f"{prints(beside)} holding an entry {_CITED} beside one no analyst section cites"
        said.append(f"{clause}, {why(len(beside))}" if network else clause)
    if network:
        undeclared = holders(record.undeclared)
        if undeclared:
            said.append(f"{prints(undeclared)} {_CITED}, {why(len(undeclared))}")
    echoed: dict[str, list[tuple[str, str]]] = {}
    for entry, tool, detonation, cited, values in record.launch_echoes:
        if cited and low in values:
            echoed.setdefault(detonation, []).append((tool, entry))
    for detonation, held in echoed.items():
        one = len({entry for _tool, entry in held}) == 1
        said.append(
            LAUNCH_ECHO_HOLDS.format(
                holders=entries_said(held),
                verb="holds" if one else "hold",
                number=detonation[1:] if detonation.startswith("d") else detonation,
            )
        )
    if not network:
        said.extend(_only_mentioned(text, record, path=path))
    return tuple(said)


# What a record that confirms nothing is, by the key a report keeps it under,
# and why it does not count.
LEFT_COMMAND = "command_line"
LEFT_ACT = "act"
LEFT_OTHER = "other_process"
LEFT_UNNAMED = "no_process"
LEFT_UNREAD = "unread_answer"
LEFT_UNLISTED = "unlisted_indicator"
LEFT_ECHO = "call_echo"
LEFT_OUT: dict[str, tuple[str, str]] = {
    LEFT_COMMAND: ("a command line", "which may only mention it"),
    LEFT_ACT: (
        "a recorded act",
        "which the publish rule does not count as writing or creating or contacting it",
    ),
    LEFT_OTHER: (
        "a record of a process",
        "which the publish rule does not place in the sample's process tree",
    ),
    LEFT_UNNAMED: ("a record", "which names no process the publish rule can read"),
    LEFT_UNREAD: ("an answer", "whose rows the publish rule cannot read"),
    LEFT_UNLISTED: ("an indicator of a signature", "which no signatures answer of this run lists"),
    LEFT_ECHO: (
        "its answer to a call that was given it",
        "where this check reads no record of it (its other fields are not taken as a confirmation "
        "of it)",
    ),
}
# Which indicator that is, where its process is of the sample's tree.
UNLISTED_OF_THE_TREE = (
    "an indicator of a signature that names a process of the sample's process tree"
)
# Why an entry whose kind can confirm a value does not where no claim cites it.
UNCITED_HOLDER = "and an entry confirms a value only where a claim cites it"
# How many records of one kind a reason names; it counts the rest.
_MENTIONS_NAMED = 3


def _only_mentioned(value: Any, corroborating: Any, *, path: bool = False) -> tuple[str, ...]:
    """Who holds a value without confirming it, in words: each holder, where and why not.

    The sandbox's own records first (a command line, a read, a record of
    another process), then each entry that holds it only in such a record, as
    one sentence over every place; then each entry that could confirm it and
    no claim cites (:data:`UNCITED_HOLDER`). "Only" is said where one holder
    is all there is. ``()`` for none. Asked only of a value no second source
    holds.
    """
    record = _as_record(corroborating)
    text = str(value or "").strip()
    if not text:
        return ()
    spellings = hive_spellings(text)
    holds_it = whole_path_in if path else whole_value_in
    found: dict[str, dict[str, None]] = {}
    near = [one.lower() for one in spellings]
    for left, where, held in record.mentions:
        # The plain search first: most records hold no part of most values.
        if any(one in held for one in near) and any(holds_it(one, held) for one in spellings):
            found.setdefault(left, {})[where] = None
    # Each entry with what holds the value in it, then the entries by that.
    in_entry: dict[tuple[str, str], dict[str, None]] = {}
    for entry, tool, left, values in record.only_in:
        if left in LEFT_OUT and any(one in values for one in near):
            in_entry.setdefault((tool, entry), {})[left] = None
    alike: dict[tuple[str, ...], dict[str, list[str]]] = {}
    for (tool, entry), lefts in in_entry.items():
        alike.setdefault(tuple(lefts), {}).setdefault(tool, []).append(entry)
    uncited: dict[str, list[str]] = {}
    for entry, tool, standing, cited, holds in record.reads:
        if not cited and standing != tool_kinds.REREADS and any(one in holds for one in near):
            uncited.setdefault(tool, []).append(entry)
    alone = bool(found) + len(alike) + bool(uncited) == 1
    only = "only " if alone else ""
    said: list[str] = []
    if found:
        places = [(_places_said(list(held)), LEFT_OUT[left][1]) for left, held in found.items()]
        said.append(f"the sandbox records it {only}{_held_in(places)}")
    for lefts_of, tools in alike.items():
        said.append(
            f"{_entries_said(tools)} {only}{_held_in([LEFT_OUT[left] for left in lefts_of])}"
        )
    sentence = ", and ".join(said)
    apart = f"{_entries_said(uncited)}, {UNCITED_HOLDER}" if uncited else ""
    return tuple(part for part in (sentence, apart) if part)


def _places_said(names: list[str]) -> str:
    """The records of one kind by name, the first :data:`_MENTIONS_NAMED`, the rest counted."""
    more = len(names) - _MENTIONS_NAMED
    return " and ".join(names[:_MENTIONS_NAMED]) + (f" and {more} more" if more > 0 else "")


def _held_in(places: Iterable[tuple[str, str]]) -> str:
    """Every place that holds a value, each with why it does not count there."""
    return ", and ".join(f"in {where}, {why}" for where, why in places)


def _entries_said(tools: Mapping[str, list[str]]) -> str:
    """The entries that hold a value, by tool, with their verb."""
    held = _tools_said([f"{tool} ({', '.join(ids)})" for tool, ids in tools.items()])
    return f"{held} {'holds' if sum(map(len, tools.values())) == 1 else 'hold'} it"


def mentioned_kwargs(report: Any, kind: str, value: str, corroborating: Any) -> dict[str, str]:
    """The judge's keep of a value the run's records only mention (:func:`_only_mentioned`).

    A file, a digest, a key, a mutex or a mailbox the judge's indicator names
    and no second source holds: kept where the judge was asked with that fact
    and kept its indicator (``unattributed`` and ``kept_by``), else ``untold``
    says why its keep publishes nothing. Empty for any other value, and for one
    that is refused whatever holds it (every host's, or cut out of a longer
    string).
    """
    text = str(value or "").strip()
    if kind not in ASKED_HOST_KINDS or (kind, _value_key(kind, text)) not in _judge_index(report):
        return {}
    record = _as_record(corroborating)
    path = kind == "path"
    if (
        text.lower() in record.cut
        or not _host_value_could_publish(kind, text)
        or _catalogue_reason(kind, text, from_strings=True, shape_asked=False)
        or second_source(text, record, path=path)
    ):
        return {}
    fact = "; ".join(_only_mentioned(text, record, path=path))
    if not fact:
        return {}
    said = _the_judge_s_keep(
        report,
        kind,
        _value_key(kind, text),
        {"unattributed": fact, "kept_by": "the judge's indicator"},
    )
    return {"untold": said["untold"]} if said.get("untold") else said


def _mentioned_in_the_run(
    report: Any, entries: Sequence[Any], cited: Collection[str], kind: str, value: str
) -> str | None:
    """:func:`_only_mentioned` read before the report exists, from the run's own entries.

    ``None`` where a record that counts holds the value: it needs no keep against
    a fact. An entry counts as it does once the report is built, where its kind
    does and a claim cites it (``cited``); one no claim cites is named with
    that, and the value is asked about.
    """
    from malspark.analysis.detonation_reads import later_detonation_name
    from malspark.reporting.launch_echo import launch_echoed

    text = str(value or "").strip()
    path = kind == "path"
    if _catalogue_reason(kind, text, from_strings=True, shape_asked=False):
        return ""
    record: SecondSources = _memo(report, "record", lambda: _corroborating_values(report))
    if second_source(text, record, path=path):
        return None
    holds_it = whole_path_in if path else whole_value_in
    spellings = hive_spellings(text)
    low = frozenset({text.lower()})

    def _held(held: str) -> bool:
        return any(holds_it(one, held) for one in spellings)

    def _echoed(entry: Any) -> bool:
        # A read of a further detonation holds no value only its launch text states.
        if not later_detonation_name(entry):
            return False
        said = launch_echoed(
            entry, [*low], lambda _value, held: _held(_written_strings(held).lower()), None
        )
        return bool(said)

    read = _memo(report, "entry_records", lambda: _entry_records(report, entries))
    only_in: list[tuple[str, str, str, frozenset[str]]] = []
    reads: list[tuple[str, str, str, bool, frozenset[str]]] = []
    for entry, tool, standing, counted, left, entry_kind in read:
        entry_id = str(getattr(entry, "id", "") or "")
        if _held(counted):
            said, apart = _recorded_apart_from_its_call(
                entry,
                None,
                _placer(report),
                entry_kind,
                lambda given: spellings if _held(given) else (),
            )
            counted, left = said.lower(), {why: held.lower() for why, held in apart.items()}
        if _held(counted):
            if _echoed(entry):
                continue
            if entry_id in cited:
                return None
            reads.append((entry_id, tool, standing, False, low))
            continue
        found = [why for why, held in left.items() if _held(held)]
        if found and not _echoed(entry):
            only_in += [(entry_id, tool, why, low) for why in found]
    whole = dataclasses.replace(record, only_in=tuple(only_in), reads=tuple(reads))
    return "; ".join(_only_mentioned(text, whole, path=path))


def _entry_records(
    report: Any, entries: Sequence[Any]
) -> list[tuple[Any, str, str, str, dict[str, str], str]]:
    """Each observing entry, its tool, its standing, its text that counts, the rest by why, and
    its kind. One whose call failed observed nothing."""
    from malspark.pipeline.validation import _answer_failed
    from malspark.reporting.asked_names import without_asked
    from malspark.reporting.builder import evidence_index_row

    placer = _placer(report)
    out: list[tuple[Any, str, str, str, dict[str, str], str]] = []
    for entry in map(without_asked, entries):
        named = str(getattr(entry, "tool", "") or "")
        row = evidence_index_row(entry)
        if getattr(entry, "repeated_of", None) or _sweeps_the_strings(row, named):
            continue
        if _answer_failed(entry):
            continue
        standing = tool_kinds.second_source_standing(row, named, _steps_run(entry))
        if standing == tool_kinds.REREADS:
            continue
        kind = tool_kinds.kind_of(row) or tool_kinds.stored_platform_kind(row)
        counted, left = _recorded_text(entry, None, placer, kind)
        tool = tool_kinds.display_name(row, named)
        out.append(
            (
                entry,
                tool,
                standing,
                counted.lower(),
                {why: held.lower() for why, held in left.items()},
                kind,
            )
        )
    return out


def _tools_said(tools: list[str]) -> str:
    return tools[0] if len(tools) == 1 else ", ".join(tools[:-1]) + " and " + tools[-1]


def _declares(tools: list[str]) -> str:
    return "declares" if len(tools) == 1 else "declare"


def _cited_entries(report: Any) -> set[str]:
    """The entries an analyst's artefact or finding cites: what a claim stands on."""
    cited: set[str] = set()
    for section in list(getattr(report, "sections", None) or []):
        origin = str(getattr(section, "source", "") or "").strip().lower()
        if origin.startswith(ANALYST_SECTION_SOURCES):
            cited.update(str(eid) for eid in (getattr(section, "evidence_ids", None) or []))
    return cited


def entries_the_claims_cite(isr_reports: Any, ledger: Iterable[Any]) -> frozenset[str]:
    """The entries the run's claims cite, read before the report's sections exist.

    What :func:`_cited_entries` reads of the sections built from the same
    artefacts and findings (``ledger_report.build_sections``).
    """
    cited: set[str] = set()
    for isr in (isr_reports or {}).values():
        claims = [*(_field(isr, "artifacts") or []), *(_field(isr, "findings") or [])]
        for claim in claims:
            cited.update(str(one) for one in _field(claim, "evidence_ids") or [])
    return frozenset(_with_what_they_repeat(cited, ledger))


def _with_what_they_repeat(cited: set[str], entries: Iterable[Any]) -> set[str]:
    """``cited`` with the entry each cited repeat was answered from: a claim citing a repeat
    the guard answered from an earlier entry stands on that entry's answer."""
    return cited | {
        str(entry.repeated_of)
        for entry in entries or ()
        if getattr(entry, "repeated_of", None) and str(getattr(entry, "id", "")) in cited
    }


def _asked_values(report: Any) -> list[str]:
    """Every value the publish rule may ask as the file's text, lower case.

    The string sweep's rows, the network block's values and the judge's
    indicator values: what :func:`publish_answer` asks of the record.
    """
    asked: list[str] = []
    static = getattr(report, "static", None)
    asked.extend(str(row.value or "") for row in getattr(static, "interesting_strings", None) or [])
    network = getattr(report, "network", None)
    if network is not None:
        asked.extend(str(row.fqdn or "") for row in network.domains)
        asked.extend(str(row.address or "") for row in network.ips)
        asked.extend(str(row.url or "") for row in network.urls)
    asked.extend(str(row.value or "") for row in getattr(report, "judge_indicators", None) or [])
    return list(dict.fromkeys(value.strip().lower() for value in asked if value.strip()))


def _asked_paths(report: Any) -> frozenset[str]:
    """The values of :func:`_asked_values` the publish rule asks as a ``path``, lower case.

    A string row's and a judge's indicator's of that kind: held by an entry
    only as a whole path (:func:`whole_path_in`).
    """
    static = getattr(report, "static", None)
    rows = [
        *(getattr(static, "interesting_strings", None) or []),
        *(getattr(report, "judge_indicators", None) or []),
    ]
    return frozenset(
        str(row.value or "").strip().lower()
        for row in rows
        if str(getattr(row, "kind", None) or getattr(row, "type", None) or "") == "path"
    )


def _entry_text(entry: Any, corpus: Any) -> str:
    """What the run saw of one entry, as text a value is found whole in.

    The corpus's read of it, which the evidence byte budget never blanks,
    else its stored answer; each text that stood beside the answer, by itself;
    and its structured answer. A text written as JSON is read for its strings
    (:func:`_written_strings`), so a path it escaped (``C:\\\\Temp``) is read
    as the path it is.
    """
    answer, beside = _read_answer(entry, corpus)
    parts = [_written_strings(text) for text in (answer, *read_apart(beside))]
    structured = getattr(entry, "structured", None)
    if structured is not None:
        parts.append("\n".join(_leaves(structured)))
    return "\n".join(part for part in parts if part)


# A sandbox view, or a section of one, whose rows are each some process's doing:
# a row that names no process there is nobody's, never the sample's.
_PROCESS_ROW_KINDS = frozenset(
    {
        "sandbox_processes",
        "sandbox_registry",
        "sandbox_dropped_files",
        "sandbox_mutexes",
        "sandbox_services",
        "sandbox_api_calls",
        # An event a rule matched is one process's act, in the event log's own fields.
        "event_rules",
    }
)
# The platform's kinds that watched the sample act, whose rows say who did what;
# the other observing kinds recovered text from the file and record no act.
_WATCHING_KINDS = OBSERVING_KINDS - {"emulated_strings", "decoded_strings", "api_hash_resolution"}
_PROCESS_ROW_SECTIONS = frozenset(
    {
        "api_calls",
        "commands",
        "dropped",
        "files",
        "mutexes",
        "processes",
        "registry",
        "services",
    }
)
# The keys a tool's row states a process's number under, the report's own id
# first and the event log's field last.
_ROW_PID_KEYS = (TRAFFIC_PROCESS_KEY, "procid", *_PID_KEYS, "ProcessId")
_ROW_TASK_KEYS = (PROCESS_TASK_KEY, "task")
# The fields that hold a command line, which may only mention a value: lower
# case, without the underscores one writer puts between the words.
_COMMAND_KEYS = frozenset(
    {"commandline", "cmdline", "cmd", "command", "commands", "parentcommandline"}
)
# The fields a row says what was done in, and the words of an act that wrote,
# created and contacted nothing.
_ACT_KEYS = ("operation", "op", "action", "EventType")
_READ_ACT_RE = re.compile(
    r"\b(?:quer(?:y|ies|ied)|reads?|enumerat\w*|delet\w*|access(?:ed)?"
    r"|open(?:s|ed)?(?! for modification))\b",
    re.IGNORECASE,
)
# The API calls whose arguments name what the call wrote, created or contacted.
_MAKING_CALL_RE = re.compile(
    r"write|setvalue|setinformation|createmutex|createmutant|createevent|createservice"
    r"|createdirectory|connect|send|download|openurl|getaddrinfo|gethostby|dnsquery"
    r"|copyfile|movefile",
    re.IGNORECASE,
)


def _recorded_apart_from_its_call(
    entry: Any, corpus: Any, placer: _Placer, kind: str, given: Callable[[str], Iterable[str]]
) -> tuple[str, dict[str, str]]:
    """:func:`_recorded_text`, what the entry's answer only repeats of its call left out.

    ``given`` names the values the caller asks about that the call's arguments hold
    (``asked_values.asked_texts``); an answer to any other call is read as it is. What
    the answer holds with the repeat and not without it is left out by :data:`LEFT_ECHO`.
    """
    text, left = _recorded_text(entry, corpus, placer, kind)
    asked = list(given("\n".join(asked_texts(getattr(entry, "args", None)))))
    if not asked:
        return text, left
    counted, left = _recorded_text(entry, corpus, placer, kind, asked=asked)
    return counted, left if counted == text else {**left, LEFT_ECHO: text}


def _less_its_call(record: Any, entry: Any, asked: Sequence[str]) -> Any:
    """A record without what repeats the arguments of the entry's call at the place the call
    gives them (``validation._without_call_echoes``), and without the values ``asked`` where a
    text of it only repeats the question; as it is where it cannot be walked."""
    from malspark.pipeline.validation import _without_call_echoes

    try:
        whole = json.dumps(record, default=str)
        rest = _without_call_echoes(whole, getattr(entry, "args", None))
        return json.loads(_less_the_question(rest, entry, asked, whole))
    except (ValueError, TypeError, RecursionError):
        return record


def _less_the_question(text: str, entry: Any, asked: Sequence[str], whole: str) -> str:
    """``text`` of an entry's answer ``whole`` without the values ``asked`` where a line of it
    only repeats what the call asked for (``asked_values.without_the_question``)."""
    from malspark.pipeline.validation import _found_none_of

    forms = [form for value in asked for form in written_forms(value)]
    given = asked_texts(getattr(entry, "args", None))
    nothing = _found_none_of(entry, given, forms)
    return without_the_question(
        text, forms, given, whole=whole, found_nothing=nothing, value_alone=True
    )


def _recorded_text(
    entry: Any, corpus: Any, placer: _Placer, kind: str, *, asked: Sequence[str] = ()
) -> tuple[str, dict[str, str]]:
    """What an observing entry holds that can be a second source, and what it holds that cannot.

    Two texts a value is found in: the one that counts, and by why it does not
    (:data:`LEFT_OUT`) everything else the entry holds. A row that names a
    process counts only where that process is of the sample's tree
    (``sample_process_tree`` where the row states it, else the process listing
    of the entry's detonation), and one that names several where each is; a row
    of a view of processes' doings (:data:`_PROCESS_ROW_KINDS`) that names none
    does not count, nor does a read, a query or a delete, nor a command line.
    A tool the platform does not know to watch the sample (one that declares no
    kind) is not known to number processes as the listing does: its row is left
    out only where the listing places its process outside the tree. An answer
    that is no record (prose, a decoder's text) is read whole. A text that stood
    beside the answer is read by the same rules, apart from it. ``asked``, the values the
    entry's own call asked for: what only repeats its call is left out.
    """
    from malspark.analysis.detonation_reads import later_detonation_name
    from malspark.providers.sandbox_tools import ACTED_BY_KEY, INDICATOR_KINDS_KEY

    watches = kind in _WATCHING_KINDS
    # A signature's row states the tree of the processes its indicators name,
    # one of them enough: each is placed by its own number here.
    signatures = kind == "sandbox_signatures"
    structured = getattr(entry, "structured", None)
    args = getattr(entry, "args", None)
    said, beside = _read_answer(entry, corpus)
    records: list[Any] = [] if structured is None else [structured]
    prose = ""
    try:
        records.append(json.loads(said))
    except (ValueError, RecursionError):
        prose = _written_strings(said)
    if asked:
        records = [_less_its_call(record, entry, asked) for record in records]
        prose = _less_the_question(prose, entry, asked, prose)

    def _by_process(*stating: Any) -> bool:
        # Whether a row must name its process: the kind's rule, or that of the
        # section the first of these states.
        sections = (held.get("section") for held in stating if isinstance(held, Mapping))
        section = next((str(named) for named in sections if named), "")
        return kind in _PROCESS_ROW_KINDS or (watches and section in _PROCESS_ROW_SECTIONS)

    strict = _by_process(*records, args)
    own = bool(records)
    read = [(record, strict) for record in records]
    # A text that stands beside the answer is read as an answer of its own, by
    # its own section where it states one.
    apart: list[str] = []
    for text in texts_in(beside):
        try:
            document = json.loads(text)
        except (ValueError, RecursionError):
            apart.append(_written_strings(text))
            continue
        read.append((document, _by_process(document, *records, args)))
    marks = [name] if (name := later_detonation_name(entry)) else []
    leaves: list[str] = []
    left: dict[str, list[str]] = {}
    for record, must_name in read:
        # Each value with whether the row it stands in counts: ``None`` before any
        # row names a process, and the reason (:data:`LEFT_OUT`) once one is left out.
        stack: list[tuple[Any, bool | str | None]] = [(record, None)]
        while stack:
            value, counts = stack.pop()
            if isinstance(value, Mapping):
                if not isinstance(counts, str):
                    row = value
                    if signatures and SAMPLE_TREE_KEY in value:
                        row = {key: item for key, item in value.items() if key != SAMPLE_TREE_KEY}
                    stated = _row_is_the_sample_s(row, placer, marks, watches)
                    counts = counts if stated is None else stated
                    if watches and _only_looked(value):
                        counts = LEFT_ACT
                made = value.get("pids")
                if watches and isinstance(made, Mapping):
                    # The names an answer lists, with the processes that made each beside them.
                    stack.extend(
                        (str(name), placer.is_the_sample_s({"pids": _listed(pids)}, marks))
                        for name, pids in reversed(list(made.items()))
                    )
                    value = {key: _less(item, made) for key, item in value.items() if key != "pids"}
                for key, item in reversed(list(value.items())):
                    if watches and (
                        (key == ACTED_BY_KEY and "indicators_stated" in value)
                        or (key == INDICATOR_KINDS_KEY and "left_out" in value)
                    ):
                        # The answer's words on its rows, listed or not: no row of the record.
                        continue
                    if watches and str(key).lower().replace("_", "") in _COMMAND_KEYS:
                        why = counts if isinstance(counts, str) else LEFT_COMMAND
                        stack.append((item, LEFT_OTHER if counts is False else why))
                        continue
                    stack.append((item, counts))
                    stack.append((str(key), counts))
            elif isinstance(value, list | tuple):
                stack.extend((item, counts) for item in reversed(value))
            elif value is not None and not isinstance(value, bool):
                if isinstance(counts, str):
                    left.setdefault(counts, []).append(_as_read(value))
                elif counts or (counts is None and not must_name):
                    leaves.append(_as_read(value))
                else:
                    why = LEFT_UNNAMED if counts is None else LEFT_OTHER
                    left.setdefault(why, []).append(_as_read(value))
    # A watcher's answer that states no rows cannot be placed: its record is read instead.
    if prose and not (watches and (strict or own)):
        leaves.append(prose)
    elif prose and not own:
        left.setdefault(LEFT_UNREAD, []).append(prose)
    # No record holds what a text beside the answer says.
    if watches and strict and apart:
        left.setdefault(LEFT_UNREAD, []).extend(apart)
    else:
        leaves.extend(apart)
    return "\n".join(leaves), {why: "\n".join(held) for why, held in left.items()}


def _as_read(value: Any) -> str:
    """One leaf of a record as text, an argument list printed with its escapes read as well, and
    one that is a JSON document with its own strings decoded: they count as the leaf does."""
    text = str(value)
    read = f"{text}\n{text.replace(chr(92) * 2, chr(92))}" if chr(92) * 2 in text else text
    return "\n".join([read, *map(runs_read_alike, json_strings(text))])


def _listed(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list | tuple) else [value]


def _less(value: Any, named: Mapping[Any, Any]) -> Any:
    """A list of names without the ones ``named`` holds; any other value as it is."""
    if not isinstance(value, list):
        return value
    return [one for one in value if not (isinstance(one, str) and one in named)]


def _only_looked(row: Mapping[str, Any]) -> bool:
    """Whether a row records an act that wrote, created and contacted nothing.

    A field that says what was done is read on any row. A ``description`` is
    read as one only where the row holds nothing nested: a signature's
    describes the signature, and its indicators under it say what was done.
    """
    acts = [row.get(key) for key in _ACT_KEYS]
    if not any(isinstance(item, Mapping | list | tuple) for item in row.values()):
        acts.append(row.get("description"))
    if any(isinstance(act, str) and _READ_ACT_RE.search(act) for act in acts):
        return True
    call = row.get("api")
    return isinstance(call, str) and bool(call) and _MAKING_CALL_RE.search(call) is None


def _row_is_the_sample_s(
    row: Mapping[str, Any], placer: _Placer, marks: Sequence[str], watches: bool
) -> bool | None:
    """Whether a process of the sample's tree made a tool's row; ``None`` where it names none."""
    stated = row.get(SAMPLE_TREE_KEY)
    if isinstance(stated, bool):
        return stated
    process = row.get("process")
    held = process if isinstance(process, Mapping) else row
    keys = (*_ROW_PID_KEYS, "id", "guest_pid") if held is not row else _ROW_PID_KEYS
    pid = next(
        (held[k] for k in keys if held.get(k) not in (None, "", []) and not _maps(held[k])), None
    )
    task = next((str(row[k]) for k in _ROW_TASK_KEYS if row.get(k)), "")
    record: dict[str, Any] = {"task": task}
    image = row.get("Image")
    if pid is not None:
        record["pids"] = pid if isinstance(pid, list) else [pid]
    elif isinstance(process, str) and process.strip():
        record["process"] = process
    elif isinstance(image, str) and image.strip():
        # The event log names the process by its image's path.
        record["process"] = _last_component(image)
    else:
        return _callers_are_the_sample_s(row, placer, marks, watches)
    if watches:
        if pid is None:
            return placer.made_by(record["process"], marks)
        return placer.is_the_sample_s(record, marks)
    whys = [placer.outside(record, mark) for mark in marks or placer.marks(record)]
    return None if not all(whys) else False


def _maps(value: Any) -> bool:
    return isinstance(value, Mapping)


def _callers_are_the_sample_s(
    row: Mapping[str, Any], placer: _Placer, marks: Sequence[str], watches: bool
) -> bool | None:
    """Whether every process a row lists as making it is the sample's; ``None`` where it lists none.

    ``processes`` as names, as numbers, or as counts by number. A row that
    counts more processes (``process_count``) than it names is not known to be
    the sample's own.
    """
    listed = row.get("processes")
    if isinstance(listed, Mapping) and not any(
        isinstance(one, Mapping | list) for one in listed.values()
    ):
        named = list(listed)
    elif isinstance(listed, list) and not any(isinstance(one, Mapping | list) for one in listed):
        named = [one for one in listed if one not in (None, "")]
    else:
        return None
    if not named:
        return None
    if not watches:
        whys = [
            placer.outside(record, mark)
            for record in map(_made_by, named)
            for mark in marks or placer.marks(record)
        ]
        return None if not all(whys) else False
    counted = row.get("process_count")
    if isinstance(counted, int) and counted > len(named):
        return False
    return all(placer.made_by(one, marks) for one in named)


def _made_by(process: Any) -> dict[str, Any]:
    """A record of the process a view names by its image, or by its number where it has none."""
    text = str(process).strip()
    return {"pids": [text]} if text.isdigit() else {"process": text}


def _read_answer(entry: Any, corpus: Any) -> tuple[str, str]:
    """An entry's answer as the run saw it and what stood beside it, read apart: the corpus's
    read of each, else the stored one."""
    read, beside = "", ""
    if corpus is not None:
        try:
            answer, beside = read_apart_of_entry(corpus, str(entry.id))
            read = "\n".join(answer)
        except Exception:  # noqa: BLE001 — the stored answer is read instead
            read, beside = "", ""
    return (
        read or str(getattr(entry, "output", "") or ""),
        beside or str(getattr(entry, "embedded_text", "") or ""),
    )


def _written_strings(text: str) -> str:
    """A tool's answer as the strings it states: a JSON answer's leaves, else its text unescaped."""
    try:
        return "\n".join(_leaves(json.loads(text)))
    except (ValueError, RecursionError):
        # Not whole JSON (a trimmed answer, or prose): its escapes are read as
        # the characters they stand for, beside the text as written.
        unescaped = text.replace("\\\\", "\\").replace('\\"', '"')
        return text if unescaped == text else f"{text}\n{unescaped}"


def _leaves(value: Any) -> Iterator[str]:
    """Every string and number a JSON value holds, its keys included, in order; behind a string
    that is a JSON document itself, its own strings decoded (``written_forms.json_strings``)."""
    stack = [value]
    while stack:
        held = stack.pop()
        if isinstance(held, Mapping):
            for key, item in reversed(list(held.items())):
                stack.append(item)
                stack.append(str(key))
        elif isinstance(held, list | tuple):
            stack.extend(reversed(held))
        elif held is not None and not isinstance(held, bool):
            yield str(held)
            if isinstance(held, str):
                yield from map(runs_read_alike, json_strings(held))


def _steps_run(entry: Any) -> int:
    """How many steps an entry's answer records it ran over the bytes it read, ``0`` for none.

    The steps its answer states (``steps``), else the steps its call named:
    a transform that ran one recovered what it answers, a read of a range
    without one is a reading of the file's bytes.
    """
    structured = getattr(entry, "structured", None)
    done = structured.get("steps") if isinstance(structured, Mapping) else None
    if not isinstance(done, list):
        args = getattr(entry, "args", None)
        done = args.get("steps") if isinstance(args, Mapping) else None
    return len(done) if isinstance(done, list) else 0


def second_source_reads(
    report: Any, ledger: Iterable[Any], corpus: Any = None
) -> list[SecondSourceRead]:
    """How each entry of the run stands to the values asked as the file's text: the build's record.

    For every entry that is not the string sweep's and holds an asked value
    (:func:`_asked_values`) whole: its tool, its standing
    (``tool_kinds.second_source_standing``), whether a claim cites it, and the
    values. The entry's text is what the run saw of it — the corpus's read,
    which the evidence byte budget never blanks, else its stored answer — read
    entry by entry, so a section printing several entries as one decides
    nothing. A read of a further detonation holds no value it holds whole
    only where it states that detonation's launch text
    (``launch_echo.launch_echoed``): such a value is recorded apart
    (``launch_echo``), with the detonation, and the entry is recorded for it
    even where it holds no other. An answer that only repeats a value its own
    call was given holds it no more than the call does, and a call that failed holds
    none. A value an entry holds only in a record
    that confirms nothing is recorded apart too (``only_in``), by what that
    record is (:data:`LEFT_OUT`). Built once at build time and stored on the
    report (``MalwareReport.second_source_reads``): the IOC table, the feed
    and the export read this one record.
    """
    from malspark.analysis.detonation_reads import later_detonation_name
    from malspark.pipeline.validation import _answer_failed
    from malspark.reporting.launch_echo import launch_echoed

    asked = _asked_values(report)
    if not asked:
        return []
    paths = _asked_paths(report)
    entries = list(ledger or ())
    cited = _with_what_they_repeat(_cited_entries(report), entries)
    static = getattr(report, "static", None)
    cut = {
        str(row.value or "").strip().lower()
        for row in getattr(static, "interesting_strings", None) or []
        if getattr(row, "cut_from", None)
    }
    # A registry key asked under one name of its hive is held under any.
    asked_as = {one.lower(): value for value in reversed(asked) for one in hive_spellings(value)}
    asked_as.update({value: value for value in asked})
    placer = _placer(report)
    index = tool_kinds.index_by_id(getattr(report, "evidence_index", None) or [])
    reads: list[SecondSourceRead] = []
    for entry in entries:
        entry_id = str(getattr(entry, "id", "") or "")
        named = str(getattr(entry, "tool", "") or "")
        row = index.get(entry_id)
        if not entry_id or getattr(entry, "repeated_of", None) or _sweeps_the_strings(row, named):
            continue
        # What a failed call writes is the failure's: it read nothing.
        if _answer_failed(entry):
            continue
        standing = tool_kinds.second_source_standing(row, named, _steps_run(entry))
        listed = row if row is not None else {"tool": named}
        kind = tool_kinds.kind_of(listed) or tool_kinds.stored_platform_kind(listed)
        reads_again = standing == tool_kinds.REREADS
        left: dict[str, str] = {}
        if reads_again:
            text = _entry_text(entry, corpus)
        else:
            text, left = _recorded_apart_from_its_call(
                entry,
                corpus,
                placer,
                kind,
                lambda given: _held_asked(asked_as, given, cut, paths),
            )
        held = _held_asked(asked_as, text.lower(), cut, paths)
        holds = sorted({asked_as[value] for value in held})
        # What an entry holds only where it confirms nothing, by why.
        only_in = {
            why: sorted({asked_as[value] for value in found} - {*holds})
            for why, part in left.items()
            if (found := _held_asked(asked_as, part.lower(), cut, paths))
        }
        detonation = later_detonation_name(entry)
        stated = holds
        if detonation and not reads_again:
            # The launch text stands in the command line too, which confirms nothing.
            whole = _entry_text(entry, corpus).lower()
            held = _held_asked(asked_as, whole, cut, paths)
            stated = sorted({*holds, *(asked_as[value] for value in held)})
        # A read of a further detonation holds no value only its launch text states.
        echoed = (
            launch_echoed(
                entry,
                stated,
                lambda value, held: (
                    value in _held_asked([value], _written_strings(held).lower(), cut, paths)
                ),
                corpus,
            )
            if stated
            else []
        )
        holds = [value for value in holds if value not in echoed]
        only_in = {
            why: rest
            for why, values in only_in.items()
            if (rest := [value for value in values if value not in echoed])
        }
        if not holds and not echoed and not only_in:
            continue
        reads.append(
            SecondSourceRead(
                entry=entry_id,
                tool=tool_kinds.display_name(row, named) if row is not None else named,
                standing=standing,
                cited=entry_id in cited,
                holds=holds,
                launch_echo=echoed,
                detonation=detonation if echoed else "",
                only_in=only_in,
            )
        )
    return reads


def _held_asked(
    asked: Iterable[str], text: str, cut: Collection[str], paths: Collection[str]
) -> list[str]:
    """The asked values ``text`` holds whole, as :func:`second_source_reads` reads one text: a
    value the sweep cut only as a whole token, a ``path`` only as a whole path."""
    return [
        value
        for value in first_holders(asked, [text])
        if (value not in cut or whole_as_held(value, text, True, path=value in paths))
        and (value not in paths or whole_path_in(value, text))
    ]


def reads_as_held(
    reads: Iterable[SecondSourceRead],
    texts: Iterable[str],
    ledger: Iterable[Any],
    corpus: Any = None,
) -> list[SecondSourceRead]:
    """``reads`` with each of ``texts`` a read holds given as its entry's text spells it.

    :func:`second_source_reads` finds a value in an entry's text without
    regard to case and records it lower case, the key the publish rule's
    lookup reads. A value exported as the text its entry holds (a form row,
    ``reporting.string_row_form``) is recorded as each spelling the entry's
    own text (:func:`_entry_text`) holds it in at a place the search finds
    it; a value the entry's text cannot be read back for keeps its key. No
    decision reads a spelling: the lookup lowers what it reads
    (:func:`_corroborating_values`).
    """
    wanted = {str(text or "").strip().lower() for text in texts} - {""}
    entries = {str(getattr(entry, "id", "") or ""): entry for entry in ledger or ()}
    out: list[SecondSourceRead] = []
    for read in reads:
        held = [value for value in read.holds if value in wanted]
        entry = entries.get(read.entry)
        if not held or entry is None:
            out.append(read)
            continue
        text = _entry_text(entry, corpus)
        low = text.lower()
        spelled: list[str] = []
        for value in read.holds:
            # A text whose case-folding changes its length cannot be read back
            # place for place: the key stays.
            found = (
                [text[at : at + len(value)] for at in whole_value_starts(value, low)]
                if value in held and len(low) == len(text)
                else []
            )
            spelled.extend(dict.fromkeys(found or [value]))
        out.append(read.model_copy(update={"holds": list(dict.fromkeys(spelled))}))
    return out


def _corroborating_values(report: Any, corpus: Any = None) -> SecondSources:
    """Everything that could confirm a value taken from the file's text, built once.

    One record per render (:class:`SecondSources`), from the report alone —
    ``corpus`` is not read, so no surface decides with more than another —
    searched for whole values rather than by containment, and deliberately
    narrow about what confirms:

    * what the sandbox recorded a process of the sample's tree writing,
      creating or starting (:func:`_made_by_the_sample`);
    * an entry an analyst cited in an artefact or a finding whose kind
      observes the sample or recovers the value, or whose tool declares no
      kind (``tool_kinds.second_source_standing``): read from the build's
      record of each entry (:func:`second_source_reads`), and on a report
      stored before that record from the entry's section, which counts only
      when every entry it stands on is cited.

    Reading the analyst's own prose corroborated anything an analyst quoted,
    and analysts quote the strings table; a claim is a second source only
    when it points at an entry that saw the value, and an entry that read the
    file's bytes again did not.
    """
    del corpus
    parts: list[str] = []
    parts.extend(_made_by_the_sample(report))

    static = getattr(report, "static", None)
    sweep_rows = list(getattr(static, "interesting_strings", None) or [])
    undeclared: list[tuple[str, str]] = []
    rereads: list[tuple[str, str]] = []
    uncited: list[tuple[str, str]] = []
    cited = _cited_entries(report)
    recorded = getattr(report, "second_source_reads", None)
    # A value is held under its key: a spelling the record keeps (``reads_as_held``) is lowered.
    reads = tuple(
        (
            read.entry,
            read.tool,
            read.standing,
            read.cited,
            frozenset(str(value).lower() for value in read.holds),
        )
        for read in recorded or ()
        if read.holds
    )
    launch_echoes = tuple(
        (
            read.entry,
            read.tool,
            read.detonation,
            read.cited,
            frozenset(str(value).lower() for value in read.launch_echo),
        )
        for read in recorded or ()
        if read.launch_echo
    )
    sections = list(getattr(report, "sections", None) or []) if recorded is None else []
    index = tool_kinds.index_by_id(getattr(report, "evidence_index", None) or [])
    # Each value a sweep row holds, with the tool and the entry of each row that
    # records its entry: the tool by the name the index gives that entry.
    swept: dict[str, list[tuple[str, str]]] = {}
    for row in sweep_rows:
        held = swept.setdefault(str(row.value or "").strip().lower(), [])
        entry = str(getattr(row, "entry", None) or "")
        if entry and all(entry != known for _tool, known in held):
            found = index.get(entry)
            held.append((tool_kinds.display_name(found) if found is not None else "", entry))
    for section in sections:
        origin = str(getattr(section, "source", "") or "").strip().lower()
        if not origin.startswith("tool:"):
            continue
        row = tool_kinds.section_entry(section, index)
        entries = {str(eid) for eid in (section.evidence_ids or [])}
        text = " ".join(_section_text(section))
        if _sweeps_the_strings(row, origin):
            continue
        if not cited & entries:
            continue
        tool = tool_kinds.display_name(row, tool_kinds.section_tool(section))
        standing = tool_kinds.second_source_standing(row, origin.removeprefix("tool:"))
        if standing != tool_kinds.REREADS and not entries <= cited:
            # A section prints its entries' answers as one: it confirms only
            # when no claim-less entry is among them, and the record of a
            # report built since reads each entry on its own.
            uncited.append((tool, text.lower()))
        elif standing == tool_kinds.OBSERVES:
            parts.append(text)
        elif standing == tool_kinds.UNDECLARED:
            undeclared.append((tool, text.lower()))
        else:
            rereads.append((tool, text.lower()))
    emulated = getattr(report, "emulated_strings", None)
    recovered = frozenset(
        value
        for value, entry in (getattr(emulated, "values", None) or {}).items()
        if str(entry) in cited
        or any(
            str(how.entry) in cited
            for how in (getattr(emulated, "recovered_by", None) or {}).get(value, ())
        )
    )
    return SecondSources(
        recovered=recovered,
        observed=" ".join(part for part in parts if part).lower(),
        reads=reads,
        undeclared=tuple(undeclared),
        rereads=tuple(rereads),
        uncited=tuple(uncited),
        cut={
            str(row.value or "").strip().lower(): str(row.cut_from)
            for row in sweep_rows
            if getattr(row, "cut_from", None)
        },
        swept={value: tuple(held) for value, held in swept.items()},
        launch_echoes=launch_echoes,
        mentions=tuple(_mentions(report)),
        only_in=tuple(
            (read.entry, read.tool, why, frozenset(str(value).lower() for value in values))
            for read in recorded or ()
            for why, values in read.only_in.items()
        ),
    )


# What a record of a written file names it by, whichever digest the sandbox took.
_WRITTEN_AS = ("path", "name", *_DIGEST_FIELDS)


def _registry_texts(key: Any, name: Any) -> list[str]:
    """What a registry record is searched in: its key and its value's whole path.

    Each as recorded and under its hive's full name, so a value of a signed-in
    user's hive is found as ``HKEY_CURRENT_USER`` too. A persistence record of
    another kind has its target alone.
    """
    under, _called, path = registry_record(key, name)
    return list(dict.fromkeys((under, path, full_hive(under), full_hive(path))))


def _made_by_the_sample(report: Any) -> list[str]:
    """What the sandbox's records say a process of the sample's tree wrote, created or started.

    Each written file's path, name and digest, each mutex, each registry value
    created or changed with its key and data, what a persistence mechanism the
    tree wrote names, and the images of the tree's own processes. A record of
    another process, or of none the report places, is no second source, nor is
    a registry read, nor a command line, which may only mention a value.
    """
    dynamic = _field(report, "dynamic")
    placer = _placer(report)
    parts: list[Any] = [] if dynamic is None else list(placer.images())
    for op in _field(dynamic, "file_operations") or []:
        if (
            isinstance(op, dict)
            and op.get("operation") in ("write", "mutex")
            and placer.is_the_sample_s(op)
        ):
            parts.extend(op.get(name) for name in _WRITTEN_AS)
    for mod in _field(dynamic, "registry_mods") or []:
        if _field(mod, "operation") in ("create", "modify") and placer.is_the_sample_s(
            {"pids": _field(mod, "pids")}
        ):
            parts.extend(_registry_texts(_field(mod, "key"), _field(mod, "value_name")))
            parts.append(_field(mod, "new_value"))
    for mech in _field(report, "persistence") or []:
        if placer.is_the_sample_s({"pids": _field(mech, "pids") or []}):
            parts.extend(_registry_texts(_field(mech, "target"), _field(mech, "value_name")))
            parts.append(_field(mech, "payload"))
    for call in _field(dynamic, "notable_apis") or []:
        if _is_the_sample_s_call(call, placer):
            parts.append(_as_read(call.get("arguments") or ""))
    return [str(part) for part in parts if part]


def _is_the_sample_s_call(call: Any, placer: _Placer) -> bool:
    """Whether an API's row is of a call that writes, creates or contacts, made by the sample alone.

    The row names its callers in one text, at most as many as the view lists:
    a row that names that many may have more.
    """
    from malspark.providers.sandbox_tools import _CALLERS_PER_API

    if not isinstance(call, Mapping) or not _MAKING_CALL_RE.search(str(call.get("api") or "")):
        return False
    named = [one for one in str(call.get("process") or "").split(", ") if one.strip()]
    return 0 < len(named) < _CALLERS_PER_API and all(placer.made_by(one) for one in named)


def _mentions(report: Any) -> list[tuple[str, str, str]]:
    """Each record of the sandbox that confirms nothing: why (:data:`LEFT_OUT`), which, its text.

    The other half of :func:`_made_by_the_sample`: every listed process's
    command line, each read, query or delete, each write, autostart record
    and API call no process of the sample's tree is found to have made, and each
    value of a signature's indicator that no answer lists, which nobody could cite.
    """
    dynamic = _field(report, "dynamic")
    placer = _placer(report)
    out: list[tuple[str, str, str]] = []

    def _say(left: str, where: str, held: Iterable[Any]) -> None:
        text = "\n".join(_as_read(one) for one in held if one)
        if text:
            out.append((left, where, text.lower()))

    def _whose(record: Mapping[str, Any]) -> str:
        names = any(record.get(key) for key in (*_PID_KEYS, *_PROCESS_KEYS))
        return LEFT_OTHER if names else LEFT_UNNAMED

    for listing in placer.listings.values() if dynamic is not None else ():
        stack = list(reversed(listing))
        while stack:
            node = stack.pop()
            stack.extend(reversed(_field(node, "children") or []))
            image = str(_field(node, "name") or "") or "a process"
            where = f"the command line of {image} (pid {_field(node, 'pid')})"
            _say(LEFT_COMMAND, where, [_field(node, "command_line")])
    for op in _field(dynamic, "file_operations") or []:
        if not isinstance(op, dict):
            continue
        held = [op.get(name) for name in _WRITTEN_AS]
        act = str(op.get("operation") or "").strip()
        if act not in ("write", "mutex"):
            _say(LEFT_ACT, f"a file {act or 'operation'}", held)
        elif not placer.is_the_sample_s(op):
            _say(_whose(op), "a mutex record" if act == "mutex" else "a file write", held)
    for mod in _field(dynamic, "registry_mods") or []:
        texts = _registry_texts(_field(mod, "key"), _field(mod, "value_name"))
        held = [*texts, _field(mod, "new_value")]
        act = str(_field(mod, "operation") or "")
        writers = {"pids": _field(mod, "pids")}
        if act not in ("create", "modify"):
            _say(LEFT_ACT, f"a registry {act or 'operation'}", held)
        elif not placer.is_the_sample_s(writers):
            _say(_whose(writers), "a registry write", held)
    for mech in _field(report, "persistence") or []:
        writers = {"pids": _field(mech, "pids") or []}
        if not placer.is_the_sample_s(writers):
            texts = _registry_texts(_field(mech, "target"), _field(mech, "value_name"))
            kind = str(_field(mech, "kind") or "").replace("_", " ")
            _say(_whose(writers), f"a {kind} record", [*texts, _field(mech, "payload")])
    for call in _field(dynamic, "notable_apis") or []:
        if isinstance(call, Mapping) and not _is_the_sample_s_call(call, placer):
            api = str(call.get("api") or "")
            left = _whose(call) if _MAKING_CALL_RE.search(api) else LEFT_ACT
            _say(left, f"the {api or 'API'} call record", [call.get("arguments")])
    for record in _field(dynamic, "indicator_records") or []:
        if _field(record, "unlisted"):
            if any(placer.whose_indicator(record, mark) == "" for mark in placer.marks(record)):
                _say(LEFT_UNLISTED, UNLISTED_OF_THE_TREE, [_field(record, "value")])
            else:
                where = "a signature's indicator no signatures answer of this run lists"
                _say(LEFT_OTHER, where, [_field(record, "value")])
    return out


def indicators_read_in_part(report: Any) -> bool:
    """Whether the report keeps an indicator no answer lists: those not read
    (``DynamicBehavior.indicators_unread``) are then not all of them."""
    return bool(
        _memo(
            report,
            "indicators_read_in_part",
            lambda: any(
                _field(record, "unlisted")
                for record in _field(_field(report, "dynamic"), "indicator_records") or []
            ),
        )
    )


def unlisted_of_the_tree(report: Any, kinds: Iterable[str], value: str) -> bool:
    """Whether a process of the sample's tree is named with a value by an indicator no answer lists.

    ``kinds`` are the kinds the value may be recorded under.
    """

    def _build() -> frozenset[tuple[str, str]]:
        placer = _placer(report)
        return frozenset(
            key
            for record in _field(_field(report, "dynamic"), "indicator_records") or []
            if _field(record, "unlisted")
            and any(placer.whose_indicator(record, mark) == "" for mark in placer.marks(record))
            for key in _indicator_keys(str(_field(record, "kind")), str(_field(record, "value")))
        )

    held: frozenset[tuple[str, str]] = _memo(report, "unlisted_of_the_tree", _build)
    return any((kind, _value_key(kind, value)) in held for kind in kinds)


def _looks_like_real_path(value: str) -> bool:
    lit_lower = value.lower()
    for ext in IOC_FILE_EXTENSIONS:
        if lit_lower.endswith(ext):
            return True
    # A location is one in any case, on any drive.
    return bool(_DRIVE_ROOT_RE.match(value)) or lit_lower.startswith(_RESOURCE_PREFIXES)


_DRIVE_ROOT_RE = re.compile(r"[A-Za-z]:[\\/]")
# The top-level folders of the Filesystem Hierarchy Standard the shared list
# does not name: a file a sample leaves in one carries no extension as often as not.
_UNIX_ROOTS = (
    "/bin/",
    "/boot/",
    "/home/",
    "/lib/",
    "/lib64/",
    "/media/",
    "/mnt/",
    "/opt/",
    "/root/",
    "/run/",
    "/sbin/",
    "/srv/",
)
_RESOURCE_PREFIXES = (*(prefix.lower() for prefix in IOC_OS_RESOURCE_PREFIXES), *_UNIX_ROOTS)


# What an exported indicator's description says of why it is published.
PUBLISHED_BECAUSE = "Published because"


def _value_evidence(rows: Sequence[Any]) -> dict[tuple[str, str], list[str]]:
    """The ledger ids each published value of the report's IOC table carries, by kind and value.

    Keyed as :func:`_with_the_publish_reason` reads the table, so an
    indicator's ids are those of the rows whose answers it prints.
    """
    out: dict[tuple[str, str], list[str]] = {}
    for row in rows:
        kind = str(row.kind or "")
        ids = list(getattr(row, "evidence_ids", None) or [])
        if ids and publishes(row.published):
            held = out.setdefault((kind, _value_key(kind, row.value)), [])
            held.extend(i for i in ids if i not in held)
    return out


def _with_the_publish_reason(objects: list[Any], rows: Sequence[Any]) -> list[Any]:
    """Each indicator with the reason the one publish rule gave for its values, in words.

    Read from the report's IOC table (``rows``, as ``builder.ioc_table``
    builds it), the answers every other surface prints, so the export says
    what the table says. The reason follows whatever description the indicator carries — the
    judge's own words for one it wrote stay first and unchanged, and the
    judge's own bundle is not touched. An indicator whose values the table
    has no published answer for keeps what it carries.
    """
    answers: dict[tuple[str, str], str] = {}
    for row in rows:
        kind = str(row.kind or "")
        if publishes(row.published):
            answers.setdefault((kind, _value_key(kind, row.value)), str(row.published))
    out: list[Any] = []
    for obj in objects:
        if not isinstance(obj, Indicator):
            out.append(obj)
            continue
        said: list[str] = []
        for value in asserted_values(obj.pattern or ""):
            answer = answers.get((value.kind, _value_key(value.kind, value.value)))
            if answer:
                why = answer.split(":", 1)[1].strip() if ":" in answer else answer
                if why and why not in said:
                    said.append(why)
        if not said:
            out.append(obj)
            continue
        reason = f"{PUBLISHED_BECAUSE}: {'; '.join(said)}."
        before = str(obj.description or "").strip()
        if before in said or before == "; ".join(said):
            # The platform's own description was the reason alone: said once.
            before = ""
        out.append(
            obj.model_copy(update={"description": f"{before} {reason}" if before else reason})
        )
    return out


def _with_the_detonations(objects: list[Any], rows: Sequence[Any], report: Any) -> list[Any]:
    """Each indicator and ``uses`` edge with the detonations its values or technique were seen in.

    Where a further detonation an agent asked for observed them
    (``reporting.detonation_marks``): an indicator takes the marks the
    report's IOC table states for the values its pattern compares, as
    ``x_malspark_observed_in`` and a clause after its description; the
    sample's ``uses`` edge to a technique takes the technique's, with the
    signatures that tag it, and a description saying what they tag; a
    cyber-observable stating such a value (:data:`_OBSERVABLE_VALUES`) takes
    the value's, and an observed-data object naming a marked observable takes
    the marks of every one it names. A copy is written; every other object,
    and every object of a run with one detonation, is returned as it was.
    """
    from malspark.reporting.detonation_marks import (
        observed_property,
        observed_words,
        signatures_listed,
        technique_words,
    )
    from malspark.reporting.ledger_projection import stated_marks

    by_value: dict[tuple[str, str], list[Any]] = {}
    for row in rows:
        held = list(getattr(row, "observed_in", None) or [])
        if held:
            kind = str(row.kind or "")
            by_value.setdefault((kind, _value_key(kind, row.value)), []).extend(held)
    by_pattern = {
        _pattern_id_for(str(m.technique_id).strip().upper()): (
            str(m.technique_id),
            list(m.observed_in),
        )
        for m in getattr(report, "ttp_mappings", None) or []
        if getattr(m, "observed_in", None)
    }
    if not by_value and not by_pattern:
        return objects
    out: list[Any] = []
    observed: dict[str, list[Any]] = {}
    for obj in objects:
        marks: list[Any] = []
        technique = ""
        if isinstance(obj, Indicator):
            marks = stated_marks(
                mark
                for value in asserted_values(obj.pattern or "")
                for mark in by_value.get((value.kind, _value_key(value.kind, value.value)), ())
            )
        elif (
            getattr(obj, "type", "") == "relationship"
            and getattr(obj, "relationship_type", "") == "uses"
            and OBSERVED_IN_PROPERTY in type(obj).model_fields
        ):
            technique, marks = by_pattern.get(str(getattr(obj, "target_ref", "") or ""), ("", []))
        elif isinstance(obj, _Observable):
            marks = stated_marks(
                mark
                for kind, value in _observable_values(obj)
                for mark in by_value.get((kind, _value_key(kind, value)), ())
            )
            if marks:
                observed[str(obj.id)] = marks
        if not marks:
            out.append(obj)
            continue
        update: dict[str, Any] = {OBSERVED_IN_PROPERTY: observed_property(marks)}
        if isinstance(obj, Indicator):
            said = observed_words(marks)
            said = f"{said[:1].upper()}{said[1:]}."
            before = str(obj.description or "").strip()
            update["description"] = f"{before} {said}" if before else said
        elif technique and signatures_listed(marks):
            # The edge to a technique says what the signatures that tag it
            # tag; a mark stored before they were recorded adds no words.
            said = technique_words(technique, marks)
            said = f"{said[:1].upper()}{said[1:]}."
            before = str(getattr(obj, "description", "") or "").strip()
            update["description"] = f"{before} {said}" if before else said
        out.append(obj.model_copy(update=update))
    if not observed:
        return out
    # An observed-data object names observables by reference: it carries the
    # marks of every marked one it names.
    return [
        obj.model_copy(update={OBSERVED_IN_PROPERTY: observed_property(marks)})
        if isinstance(obj, ObservedData)
        and (
            marks := stated_marks(
                mark for ref in obj.object_refs for mark in observed.get(str(ref), ())
            )
        )
        else obj
        for obj in out
    ]


# The IOC-table kind of the value each cyber-observable type states, by the
# property that states it; a ``file`` states its digests.
_OBSERVABLE_VALUES: dict[str, tuple[str, str]] = {
    "domain-name": ("domain", "value"),
    "ipv4-addr": ("ip", "value"),
    "ipv6-addr": ("ip", "value"),
    "url": ("url", "value"),
    "email-addr": ("email", "value"),
    "mutex": ("mutex", "name"),
    "windows-registry-key": ("registry", "key"),
}


def _observable_values(obj: Any) -> list[tuple[str, str]]:
    """``(kind, value)`` of each value a cyber-observable states."""
    kind_type = str(getattr(obj, "type", "") or "")
    if kind_type == "file":
        hashes = getattr(obj, "hashes", None) or {}
        return [("hash", str(v)) for v in hashes.values() if v]
    held = _OBSERVABLE_VALUES.get(kind_type)
    if held is None:
        return []
    kind, field = held
    value = getattr(obj, field, None)
    if value is None:
        value = (getattr(obj, "model_extra", None) or {}).get(field)
    return [(kind, str(value))] if value else []


def _host_reputation(report: Any, host: str) -> dict[str, Any] | None:
    """What a reputation provider said about this host, from the network block."""
    network = getattr(report, "network", None)
    if network is None or not host:
        return None
    for domain in network.domains:
        if domain.fqdn.strip().lower().rstrip(".") == host:
            reputation = domain.reputation
            return reputation if isinstance(reputation, dict) else None
    return None


def _lineage_marks(
    roots: list[ProcessNode], file_name: str, sha256: str
) -> dict[tuple[int, int, str, str], dict[str, Any]]:
    """What the sample's lineage rule says of each process it leaves out of the sample's tree.

    By process identity, the properties its observable carries, read per
    listed process of each task (:func:`placement_by_task`), never per pid: a process
    outside the tree carries :data:`SAMPLE_TREE_PROPERTY` ``false``. A process
    that stands in two places takes the answer nearest the sample's tree. A
    process of the tree carries nothing, nor does a reading of a tree
    process's pid that records no lineage of its own, nor every process of a
    task whose listing names no process of the sample: it says nothing either way.
    """
    outside: dict[tuple[int, int, str, str], bool] = {}
    for node, where in placement_by_task(roots, file_name, sha256):
        if where == PLACED_UNSTATED:
            continue
        key = process_identity(node)
        outside[key] = outside.get(key, True) and where == PLACED_OUTSIDE
    return {key: {SAMPLE_TREE_PROPERTY: False} for key, held in outside.items() if held}


def _processes_to_observables(
    roots: list[ProcessNode],
    marks: Mapping[tuple[int, int, str, str], Mapping[str, Any]] | None = None,
) -> list[File | Process | Directory]:
    """The process tree as STIX 2.1 observables: processes, their images, their children.

    A process's name is the file it ran from — STIX 2.1 has no ``name`` on a
    process — so it becomes a ``file`` observable the process names by
    ``image_ref``, and one image run twice is one file. An image name wholly
    one path (:func:`image_path_parts`) is the file's base name in a
    ``directory`` object its ``parent_directory_ref`` names, one per folder,
    written before the first file in it; any other name is the file's whole.
    The tree is kept by ``child_refs``.

    One process is one object: a process that stands under two parents (two
    readings of its parent that differ, each holding it) is written once, with
    the children of every place it stands, and each parent names it.

    A process the sample's lineage rule leaves out of the sample's tree is
    kept, with its place in the tree, and carries what the rule says of it
    (``marks``, :func:`_lineage_marks`): the sandbox watched it, and it is not
    the sample's.
    """
    out: list[File | Process | Directory] = []
    images: dict[str, File] = {}
    folders: dict[str, Directory] = {}

    def _image(name: str) -> File:
        """The file of an image name, in its directory where the name is wholly one path."""
        parts = image_path_parts(name)
        if parts is None:
            return File(name=name)
        directory, base = parts
        folder = folders.get(directory)
        if folder is None:
            folder = folders[directory] = Directory(path=directory)
            out.append(folder)
        # The id the standard derives from the name and the parent, passed in:
        # the file model a judge's answer is read with derives its own as before.
        derived = json_canonical({"name": base, "parent_directory_ref": folder.id})
        return File(
            id=f"file--{uuid.uuid5(SCO_NAMESPACE, derived)}",
            name=base,
            parent_directory_ref=folder.id,
        )

    places: dict[tuple[int, int, str, str], list[ProcessNode]] = {}
    pending = list(reversed(roots))
    while pending:
        node = pending.pop()
        places.setdefault(process_identity(node), []).append(node)
        pending.extend(reversed(node.children))
    made: dict[tuple[int, int, str, str], str] = {}
    path: set[tuple[int, int, str, str]] = set()

    def _walk(node: ProcessNode) -> str:
        key = process_identity(node)
        if key in made:
            return made[key]
        process = Process(
            pid=node.pid,
            command_line=node.command_line or None,
            image_ref=None,
            child_refs=[],
            **(marks or {}).get(key, {}),
        )
        made[key] = process.id
        # A process that stands below itself (a repeat of an ancestor further
        # down) is not named as a child: the ancestor holds that place's
        # children already, and ``child_refs`` stays a tree.
        path.add(key)
        children: list[str] = []
        for place in places[key]:
            for child in place.children:
                if process_identity(child) in path:
                    continue
                ref = _walk(child)
                if ref not in children:
                    children.append(ref)
        path.discard(key)
        image_ref = None
        if node.name:
            image = images.get(node.name)
            if image is None:
                image = images[node.name] = _image(node.name)
                out.append(image)
            image_ref = image.id
        process = process.model_copy(update={"image_ref": image_ref, "child_refs": children})
        out.append(process)
        return process.id

    # Every root: the STIX bundle is the machine-readable form a reader of the
    # page is pointed to for what the page leaves out.
    for root in roots:
        _walk(root)
    return out


# Type-only re-exports keep linters happy when this module is grepped.
_ = (AttackPattern,)
