"""STIX 2.1 Domain Object schemas with per-claim confidence intervals.

Adds ``ConfidenceAnnotatedRelationship``.

Literature gap: No existing system adds per-claim uncertainty scores and
multi-agent attribution metadata to STIX 2.1 Relationship objects. Standard
STIX 2.1 defines a top-level 'confidence' property (0-100 integer) on SDOs
but it is rarely populated and carries no evidence provenance.

Malspark extends Relationship with three novel fields:
  - confidence:            Float 0.0-1.0, the judge's own confidence in this
                           relationship. Nothing recomputes it downstream.
  - evidence_basis:        Which data domain(s) support this relationship
                           (e.g. "static+dynamic", "network", "all").
  - contributing_agents:   Which analysis agents observed supporting evidence.

These fields are STIX custom properties (prefixed with 'x_malspark_') to comply
with the STIX 2.1 custom property specification and avoid namespace collisions.

EvidenceBasis: controlled vocabulary of evidence provenance categories.
  - "static"              PE/ELF binary + decompiled code evidence
  - "dynamic"             Sandbox behavior trace evidence
  - "network"             Network capture evidence
  - "static+dynamic"      Two of the three corroborate it
  - "dynamic+network"     Two of the three corroborate it
  - "static+network"      Two of the three corroborate it
  - "all"                 All three corroborate it

Usage in judge prompt: the judge is instructed to populate these fields per
relationship object, and is shown the evidence summary
(``pipeline.evidence_summary``) — every source that named each technique and
what each of them said its own confidence was. It sets the number; nothing
computes one for it, and nothing adjusts the one it sets.

Backward compatibility: All new fields are Optional with safe defaults so
existing code producing plain Relationship objects still works. The Bundle
union type is updated to include ConfidenceAnnotatedRelationship.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from malspark.core.previous_name import PREVIOUS_NAME
from malspark.schemas.judgement import JudgeAssessment

# A custom property a bundle stored before the product's rename (T-576) names
# under the previous name; read as the same property (``x_malspark_*``).
_PREVIOUS_PROPERTY_PREFIX = f"x_{PREVIOUS_NAME}_"
_PROPERTY_PREFIX = "x_malspark_"


def with_current_property_names(value: Any) -> Any:
    """``value`` with every ``x_<previous name>_*`` key, at any depth, under its current name.

    A pure copy for a stored bundle read as JSON (the bundle endpoint, the run
    diff); a key already under the current name wins over its previous-name twin.
    """
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and key.startswith(_PREVIOUS_PROPERTY_PREFIX):
                continue
            out[key] = with_current_property_names(item)
        for key, item in value.items():
            if isinstance(key, str) and key.startswith(_PREVIOUS_PROPERTY_PREFIX):
                renamed = _PROPERTY_PREFIX + key[len(_PREVIOUS_PROPERTY_PREFIX) :]
                out.setdefault(renamed, with_current_property_names(item))
        return out
    if isinstance(value, list):
        return [with_current_property_names(item) for item in value]
    return value


def current_property_names_in_place(bundle: dict[str, Any]) -> None:
    """Rename a raw bundle's and its objects' ``x_<previous name>_*`` keys, in place.

    For a judge answer stored before the rename, read before the schema: each
    dict stays the same object (callers key the objects by identity), and a key
    already under the current name wins over its previous-name twin.
    """
    holders = [bundle, *(o for o in bundle.get("objects") or [] if isinstance(o, dict))]
    for held in holders:
        for key in [
            k for k in held if isinstance(k, str) and k.startswith(_PREVIOUS_PROPERTY_PREFIX)
        ]:
            value = held.pop(key)
            held.setdefault(_PROPERTY_PREFIX + key[len(_PREVIOUS_PROPERTY_PREFIX) :], value)


def _generate_uuid() -> str:
    """Generate a standard UUID string for STIX objects."""
    return str(uuid.uuid4())


def get_utcnow() -> datetime:
    """Helper to return aware UTC datetime for STIX timestamp defaults."""
    return datetime.now(UTC)


# The namespace a technique's object id is derived in. A UUIDv5 over the
# technique id, so one technique is one object across exports and across runs,
# whichever bundle carries it — the judge's own or the export — and never a
# UUID copied out of the STIX documentation.
ATTACK_PATTERN_NAMESPACE = uuid.UUID("2f0b4c10-6f7e-5b6a-9d3b-1f6a5c7e8d90")


# The judge's own bundle is a draft: the export is the bundle that went through
# the publish rule (grounded indicators, technique ids the catalogue holds, one
# producer). Wherever the API serves the judge's bundle, it says so in this
# property and sentence, so a scanner or a reader never takes it for the export.
UNPUBLISHED_PROPERTY = "x_malspark_published"
UNPUBLISHED_NOTICE = (
    "This is the judge's own bundle, an unpublished draft: it did not pass the publish rule "
    "(grounded indicators, technique ids of the ATT&CK catalogue, one producer), so an "
    "object in it may be one the report does not publish. The export is the published bundle."
)


# The namespace the export derives every other object id it writes in
# (``reporting.renderers.stix_renderer``): a UUIDv5 over the object's kind, the
# report's identity (the sample's SHA-256 and the time the report was built)
# and what identifies the object (a pattern, a relationship's ends), so one
# object of one report is one object across renders, and another run of the
# sample is other objects.
STIX_ID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "malspark:stix")


def attack_pattern_id(technique_id: str) -> str:
    """The object id of one ATT&CK technique. The same id every time."""
    return f"attack-pattern--{uuid.uuid5(ATTACK_PATTERN_NAMESPACE, technique_id)}"


# ---------------------------------------------------------------------------
# Evidence basis controlled vocabulary
# ---------------------------------------------------------------------------

EvidenceBasis = Literal[
    "static",
    "dynamic",
    "network",
    "static+dynamic",
    "dynamic+network",
    "static+network",
    "all",
    "unknown",
]


# ---------------------------------------------------------------------------
# STIX Domain Objects (unchanged from original)
# ---------------------------------------------------------------------------


class _SpecConformantModel(BaseModel):
    """Serialises the way STIX 2.1 requires, rather than the way pydantic defaults to.

    Two spec rules pydantic will happily break for you, both found on 2026-08-08 when
    the OASIS ``cti-stix-validator`` was pointed at our output for the first time:

    * **null properties are not allowed in STIX** — an absent optional property must be
      omitted, not serialised as ``null``. Pydantic emits ``"description": null``.
    * **empty arrays are not allowed** — a list-valued property that is present must be
      non-empty. Our ``malware_types`` and ``indicator_types`` default to ``[]``.

    Overriding the dump methods rather than fixing call sites is deliberate: the bundle
    is serialised in several places (renderer, API, long-term memory) and a rule that
    holds only where somebody remembered to pass a flag is not a rule.
    """

    @model_validator(mode="before")
    @classmethod
    def _current_property_names(cls, data: Any) -> Any:
        """A stored object's ``x_<previous name>_*`` properties under their current names."""
        if isinstance(data, dict) and any(
            isinstance(key, str) and key.startswith(_PREVIOUS_PROPERTY_PREFIX) for key in data
        ):
            return {
                (
                    _PROPERTY_PREFIX + key[len(_PREVIOUS_PROPERTY_PREFIX) :]
                    if isinstance(key, str) and key.startswith(_PREVIOUS_PROPERTY_PREFIX)
                    else key
                ): value
                for key, value in data.items()
            }
        return data

    def model_dump(self, **kwargs: Any) -> dict[str, Any]:
        kwargs.setdefault("exclude_none", True)
        cleaned = _drop_empty_sequences(super().model_dump(**kwargs))
        assert isinstance(cleaned, dict)  # noqa: S101 - a model always dumps to a mapping
        return cleaned

    def model_dump_json(self, **kwargs: Any) -> str:
        import json as _json

        kwargs.setdefault("exclude_none", True)
        kwargs.pop("mode", None)
        return _json.dumps(self.model_dump(mode="json", **kwargs))


def _drop_empty_sequences(value: Any) -> Any:
    """Recursively remove empty lists/dicts, which STIX forbids as present properties.

    Applied to the dumped structure rather than to the model, so a field that is
    *meaningfully* empty in Python still round-trips through the object graph and only
    disappears at the wire format — which is the only place the spec has an opinion.
    """
    if isinstance(value, dict):
        return {
            k: _drop_empty_sequences(v)
            for k, v in value.items()
            if not (isinstance(v, list | dict) and not v)
        }
    if isinstance(value, list):
        return [_drop_empty_sequences(v) for v in value]
    return value


class STIXObject(_SpecConformantModel):
    """Base generic properties for all STIX Domain Objects (SDOs).

    ``spec_version`` is **required** on every SDO in STIX 2.1 — it moved from the
    bundle (where 2.0 put it) onto the objects themselves. We emitted it nowhere, so
    every bundle this project ever produced was, strictly, not identifiable as 2.1:
    a consumer applying the spec falls back to 2.0 semantics, and the OASIS
    ``cti-stix-validator`` refuses the object outright.

    Found by running that validator over four bundles from real runs, while
    measuring something else entirely. Our own integrity pass has opinions about
    empty patterns, duplicate attack-patterns and dangling references, and no
    opinion at all about this — which
    is the argument for grading output with someone else's instrument, demonstrated
    on ourselves.
    """

    type: str
    id: str
    spec_version: Literal["2.1"] = "2.1"
    created: datetime = Field(default_factory=get_utcnow)
    modified: datetime = Field(default_factory=get_utcnow)
    # The identity that produced the object. The export names this platform's
    # own identity on every object it publishes; ``None`` keeps the property
    # out of a bundle that has no identity to name.
    created_by_ref: str | None = None
    # The marking definitions that apply to the object. The export names the
    # report's TLP marking (``TLP_MARKING_IDS``) on every object it publishes;
    # empty, and so absent from the dump, elsewhere.
    object_marking_refs: list[str] = Field(default_factory=list)

    @field_serializer(
        "created",
        "modified",
        "valid_from",
        "valid_until",
        "first_seen",
        "last_seen",
        "start_time",
        "stop_time",
        "first_observed",
        "last_observed",
        "published",
        when_used="json-unless-none",
        check_fields=False,
    )
    def _to_the_millisecond(self, value: datetime) -> str:
        """STIX 2.1 asks ``created`` and ``modified`` for millisecond precision.

        Written with three digits always: a whole second would otherwise be
        written with none, and be refused.
        """
        return (
            _as_utc(value).astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        )


# A property of a judge object that the platform's model for its type does not
# declare, or declares and cannot hold as written, or declares and the export
# does not carry: recorded, never asked about, and the judge's own bundle keeps
# it as written.
PROPERTY_NOT_CARRIED_CODE = "stix.property_not_carried"

# The kill chains the export names a phase of: the ones the standard's own
# examples and the ATT&CK catalogue use. A phase of any other chain is the
# judge's invention of a vocabulary, and is not carried.
KNOWN_KILL_CHAINS = frozenset({"mitre-attack", "lockheed-martin-cyber-kill-chain"})


class KillChainPhase(BaseModel):
    """STIX 2.1 kill-chain-phase: a phase of a named kill chain, both parts required."""

    model_config = ConfigDict(extra="forbid")

    kill_chain_name: str
    phase_name: str


def _as_utc(moment: datetime) -> datetime:
    """``moment`` as an aware time: a timestamp with no zone is read as UTC, as STIX says."""
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def _utc(moment: datetime | None) -> datetime | None:
    """``moment`` in UTC, so it is written with ``Z``: a timestamp with no zone is read as UTC."""
    if moment is None:
        return None
    return _as_utc(moment).astimezone(UTC)


def _ordered(earlier: datetime | None, later: datetime | None, *, strict: bool) -> bool:
    """Whether ``later`` follows ``earlier`` (or equals it, unless ``strict``).

    True when either is absent: nothing was stated to order.
    """
    if earlier is None or later is None:
        return True
    first, last = _as_utc(earlier), _as_utc(later)
    return last > first if strict else last >= first


class Indicator(STIXObject):
    """STIX 2.1 Indicator representing a pattern that denotes malicious behavior."""

    type: Literal["indicator"] = "indicator"
    id: str = Field(default_factory=lambda: f"indicator--{_generate_uuid()}")
    name: str | None = None
    description: str | None = None
    # Empty, and so absent from the dump, when nobody wrote one: STIX 2.1 makes
    # the property optional, and the ``malicious-activity`` this defaulted to
    # was published as the judge's word on an indicator it had left untyped.
    indicator_types: list[str] = Field(default_factory=list)
    pattern: str
    pattern_type: str = "stix"
    valid_from: datetime = Field(default_factory=get_utcnow)
    # Absent when nobody wrote one: an indicator with no end is valid until it
    # is revoked, and no end is invented for it. STIX 2.1 requires it to be
    # later than ``valid_from``.
    valid_until: datetime | None = None
    kill_chain_phases: list[KillChainPhase] = Field(default_factory=list)
    # See ``EVIDENCE_REFS_PROPERTY``: the ledger entries the report's IOC table
    # ties to the indicator's values.
    x_malspark_evidence_refs: list[str] | None = None
    # See ``OBSERVED_IN_PROPERTY``.
    x_malspark_observed_in: list[dict[str, str]] | None = None

    @field_validator("valid_from", "valid_until", mode="after")
    @classmethod
    def _in_utc(cls, value: datetime | None) -> datetime | None:
        return _utc(value)

    @model_validator(mode="after")
    def _valid_until_follows_valid_from(self) -> Indicator:
        # ``valid_from`` defaults to the clock, and an order checked against a
        # time nobody wrote would depend on when the object was read.
        if "valid_from" in self.model_fields_set and not _ordered(
            self.valid_from, self.valid_until, strict=True
        ):
            raise ValueError("valid_until must be later than valid_from")
        return self


class Malware(STIXObject):
    """STIX 2.1 Malware representation.

    The three ``x_malspark_`` properties are declared rather than passed through.
    Pydantic ignores keys a model does not declare, so the judge's fallback
    builder had been setting ``x_malspark_fallback_reasoning`` on this object for
    debug consumers, its own comment said so, and the property reached no
    consumer at all: it was dropped at validation, before any dump. That is the
    same shape as the renamed output ceiling of Section 3.8 -- a guarantee
    stated where nothing reads it -- so the fields are on the model now, where
    the serialiser can see them.

    ``None`` keeps them out of the bundle entirely, which is what STIX requires
    of an absent property.
    """

    type: Literal["malware"] = "malware"
    id: str = Field(default_factory=lambda: f"malware--{_generate_uuid()}")
    name: str
    description: str | None = None
    # ``None`` when the judge did not say. STIX requires the property, so the
    # judge is asked for it (``stix.is_family_missing``); the ``False`` this
    # defaulted to was a statement nobody made.
    is_family: bool | None = None
    malware_types: list[str] = Field(default_factory=list)
    aliases: list[str] = Field(default_factory=list)
    kill_chain_phases: list[KillChainPhase] = Field(default_factory=list)
    # When the malware was first and last seen, as the judge wrote them; STIX
    # 2.1 requires ``last_seen`` not to precede ``first_seen``.
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    # The sample files this malware object stands for, as the judge related
    # them: the ids of ``file`` objects in the same bundle.
    sample_refs: list[str] = Field(default_factory=list)
    x_malspark_fallback_reasoning: str | None = None
    x_malspark_degraded_path: bool | None = None
    x_malspark_model_only_technique_ids: list[str] | None = None
    # See ``EVIDENCE_REFS_PROPERTY``.
    x_malspark_evidence_refs: list[str] | None = None

    @field_validator("first_seen", "last_seen", mode="after")
    @classmethod
    def _in_utc(cls, value: datetime | None) -> datetime | None:
        return _utc(value)

    @model_validator(mode="after")
    def _last_seen_follows_first_seen(self) -> Malware:
        if not _ordered(self.first_seen, self.last_seen, strict=False):
            raise ValueError("last_seen must not be earlier than first_seen")
        return self


# The ledger entries the run's record ties to an exported object: ``ev_``
# ids, deduplicated, in ledger order. The export writes it from the record
# (``reporting.renderers.stix_renderer``), and only where the record holds
# such a tie; an object the record ties to nothing carries no such property.
EVIDENCE_REFS_PROPERTY = "x_malspark_evidence_refs"

# On the sample's ``uses`` edge to a published technique, the words every
# surface states its evidence in beside the entries
# (``reporting.technique_evidence``): the sandbox items among its sources,
# named apart from ``x_malspark_evidence_refs``, or, where its statements cite
# no ledger entry and it has no item, ``NO_LEDGER_ENTRY`` in place of those.
# Absent on every other object and every other edge.
EVIDENCE_NOTE_PROPERTY = "x_malspark_evidence_note"

# The detonations of the sample an exported indicator's values, or the
# technique a ``uses`` edge points at, were observed in, where a further
# detonation an agent asked for observed them: each ``{"detonation": "d2",
# "launched_with": "<arguments>"}``, the job's own as ``{"detonation": "d1"}``
# (``reporting.detonation_marks``); on a ``uses`` edge each also lists, as
# ``signatures``, the detonation's sandbox signatures that tag the technique,
# each ``{"name": …, "technique_id": …}`` with ``revoked_by`` where the id it
# tags was revoked and ``sample_process_tree`` where its hits say whether they
# are of the sample's process tree. Absent where only the job's own did.
OBSERVED_IN_PROPERTY = "x_malspark_observed_in"


class Relationship(STIXObject):
    """STIX 2.1 Relationship structure to connect SDOs (plain, no annotation)."""

    type: Literal["relationship"] = "relationship"
    id: str = Field(default_factory=lambda: f"relationship--{_generate_uuid()}")
    relationship_type: str
    source_ref: str
    target_ref: str
    description: str | None = None
    start_time: datetime | None = None
    stop_time: datetime | None = None
    # See ``EVIDENCE_REFS_PROPERTY`` and ``EVIDENCE_NOTE_PROPERTY``.
    x_malspark_evidence_refs: list[str] | None = None
    x_malspark_evidence_note: str | None = None
    # See ``SUPPORT_PROPERTY``.
    x_malspark_support: str | None = None
    x_malspark_support_note: str | None = None
    # See ``OBSERVED_IN_PROPERTY``.
    x_malspark_observed_in: list[dict[str, Any]] | None = None

    @field_validator("start_time", "stop_time", mode="after")
    @classmethod
    def _in_utc(cls, value: datetime | None) -> datetime | None:
        return _utc(value)

    @model_validator(mode="after")
    def _stop_time_follows_start_time(self) -> Relationship:
        if not _ordered(self.start_time, self.stop_time, strict=True):
            raise ValueError("stop_time must be later than start_time")
        return self


class ConfidenceAnnotatedRelationship(STIXObject):
    """STIX 2.1 Relationship with per-claim confidence interval and provenance.

    This extends the plain Relationship with three custom properties that
    represent a novel contribution: evidence-grounded uncertainty quantification
    in STIX intelligence bundles.

    Attributes:
        relationship_type:      Standard STIX relationship type verb
                                (e.g., "uses", "indicates", "attributed-to").
        source_ref:             STIX ID of the source object.
        target_ref:             STIX ID of the target object.
        x_malspark_confidence:    The judge's confidence [0.0, 1.0] in this
                                relationship claim, set from the evidence
                                summary it was shown. Carried through to the
                                capability matrix unchanged.
        x_malspark_evidence_basis: Which analysis domain(s) produced supporting
                                evidence. Uses EvidenceBasis controlled vocab.
        x_malspark_contributing_agents: List of agent IDs that observed evidence
                                supporting this relationship. Empty = LLM-inferred.
        x_malspark_technique_id:  MITRE ATT&CK technique ID if applicable.
    """

    type: Literal["relationship"] = "relationship"
    id: str = Field(default_factory=lambda: f"relationship--{_generate_uuid()}")
    relationship_type: str
    source_ref: str
    target_ref: str
    description: str | None = None
    start_time: datetime | None = None
    stop_time: datetime | None = None

    # Custom extension fields (STIX 2.1 custom property convention: x_ prefix).
    # ``None`` where nobody wrote one, which keeps the property out of the
    # bundle. They defaulted to 0.5 and ``unknown``, so a relationship the
    # judge wrote without a number — and the relationships the text fallback
    # builds — were published carrying a confidence nobody had stated.
    #
    # Typed loosely on purpose. They were typed strictly (a number in 0–1, a
    # basis from the list), and a relationship failing that type parsed as a
    # plain ``Relationship`` instead — the whole annotation gone, nothing
    # recorded. A value outside the schema is the judge's answer and is kept as
    # written; ``pipeline.validation.annotation_out_of_schema_violations`` asks
    # about it, and a reader takes a number only when it is one in 0–1
    # (:func:`stated_confidence`).
    x_malspark_confidence: float | str | None = None
    x_malspark_evidence_basis: str | None = None
    x_malspark_contributing_agents: list[str] | str = Field(default_factory=list)
    x_malspark_technique_id: str | None = None
    # See ``EVIDENCE_REFS_PROPERTY`` and ``EVIDENCE_NOTE_PROPERTY``.
    x_malspark_evidence_refs: list[str] | None = None
    x_malspark_evidence_note: str | None = None
    # See ``SUPPORT_PROPERTY``.
    x_malspark_support: str | None = None
    x_malspark_support_note: str | None = None
    # See ``OBSERVED_IN_PROPERTY``.
    x_malspark_observed_in: list[dict[str, Any]] | None = None

    @field_validator("start_time", "stop_time", mode="after")
    @classmethod
    def _in_utc(cls, value: datetime | None) -> datetime | None:
        return _utc(value)

    @model_validator(mode="after")
    def _stop_time_follows_start_time(self) -> ConfidenceAnnotatedRelationship:
        if not _ordered(self.start_time, self.stop_time, strict=True):
            raise ValueError("stop_time must be later than start_time")
        return self

    @property
    def is_high_confidence(self) -> bool:
        """True if confidence >= 0.80 (two-sigma threshold); a missing one is not."""
        stated = stated_confidence(self.x_malspark_confidence)
        return stated is not None and stated >= 0.80

    @property
    def is_multi_domain(self) -> bool:
        """True if evidence spans more than one analysis domain."""
        basis = self.x_malspark_evidence_basis or ""
        return "+" in basis or basis == "all"

    def confidence_label(self) -> str:
        """Human-readable confidence tier label."""
        stated = stated_confidence(self.x_malspark_confidence)
        if stated is None:
            return "NOT ASSESSED"
        if stated >= 0.90:
            return "HIGH"
        if stated >= 0.70:
            return "MEDIUM"
        if stated >= 0.50:
            return "LOW"
        return "SPECULATIVE"


def produced_by(obj: STIXObject, producer: str) -> STIXObject:
    """A copy of ``obj`` naming ``producer`` as the identity that produced it.

    A copy, so the bundle the object came from keeps what it said. The export
    calls it for every object it publishes; which producer an object already
    names, and whether that one is kept, is the renderer's decision.
    """
    return obj.model_copy(update={"created_by_ref": producer})


def spelled_as(indicator: Indicator, pattern: str) -> Indicator:
    """A copy of ``indicator`` with its pattern in the spelling a conforming tool matches.

    For a pattern that names what the indicator's own does, a registry hive by
    its full name for one: a spelling, never another value. The object given
    keeps what its author wrote.
    """
    return indicator.model_copy(update={"pattern": pattern})


def crediting_only(obj: Any, agents: list[str]) -> Any:
    """A copy of a relationship crediting ``agents`` and no one else.

    A copy, so the judge's own bundle keeps every name it wrote. The export
    calls it for a credit the judge was asked about and kept, naming an agent
    no source of that name stands behind, and records that it did.
    """
    return obj.model_copy(update={"x_malspark_contributing_agents": agents})


def stated_confidence(value: Any) -> float | None:
    """A confidence as a number in 0–1, or ``None`` when it is not one.

    ``None`` for an absent value and for one outside the scale: ``95`` or
    ``"high"`` is a statement the judge is asked about, not a number any reader
    may put on a technique.
    """
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if 0.0 <= number <= 1.0 else None


class AttackPattern(STIXObject):
    """STIX 2.1 Attack Pattern, used to represent MITRE ATT&CK TTPs."""

    type: Literal["attack-pattern"] = "attack-pattern"
    id: str = Field(default_factory=lambda: f"attack-pattern--{_generate_uuid()}")
    name: str
    description: str | None = None
    external_references: list[dict] = Field(default_factory=list)
    aliases: list[str] = Field(default_factory=list)
    kill_chain_phases: list[KillChainPhase] = Field(default_factory=list)


# How the run's sources stand behind a published technique no source of which
# is behaviour (``analysis.corroboration.support_label``): ``capability`` or
# ``unobserved``, written by the export on this run's ``uses`` edge to the
# technique, with the sentence its ATT&CK row prints
# (``x_malspark_support_note``). On the edge and not on the attack-pattern, whose
# id is the same in every export: the edge is this run's claim. The
# relationship type stays ``uses``. Absent for a technique with a behaviour
# source.
SUPPORT_PROPERTY = "x_malspark_support"


# ---------------------------------------------------------------------------
# Extended SDOs — populated by the report node's ExtendedSTIXRenderer.
# ---------------------------------------------------------------------------


class Identity(STIXObject):
    """STIX 2.1 Identity — used to mark Malspark itself as the report producer."""

    type: Literal["identity"] = "identity"
    id: str = Field(default_factory=lambda: f"identity--{_generate_uuid()}")
    name: str
    identity_class: str = "software"
    description: str | None = None


class ObservedData(STIXObject):
    """STIX 2.1 Observed Data — a snapshot of sandbox observations.

    The observables are objects of the bundle, named by ``object_refs``. The
    2.0 form — an ``objects`` dictionary of embedded observables — is
    deprecated in 2.1, and the one this used to carry held ``process`` entries
    with no id and a ``name`` 2.1 does not define, which the OASIS validator
    could not read at all. ``number_observed`` is how many times the snapshot
    was seen: one sandbox run is one.
    """

    type: Literal["observed-data"] = "observed-data"
    id: str = Field(default_factory=lambda: f"observed-data--{_generate_uuid()}")
    first_observed: datetime = Field(default_factory=get_utcnow)
    last_observed: datetime = Field(default_factory=get_utcnow)
    number_observed: int = 1
    object_refs: list[str] = Field(default_factory=list)
    # See ``OBSERVED_IN_PROPERTY``.
    x_malspark_observed_in: list[dict[str, Any]] | None = None


# The namespace STIX 2.1 derives Cyber-observable ids in (section 2.9).
SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")


class _Observable(_SpecConformantModel):
    """A STIX 2.1 Cyber-observable: an id, a type and the common SCO properties.

    Every property the standard defines for the type is declared, optional as
    the standard makes it, so nothing the judge wrote under a defined name is
    lost at validation. A custom ``x_`` property is kept as written (``extra``
    is allowed for that); a property the standard does not define for the type
    never reaches this model — the post-processor sets such an object aside
    with a recorded ``stix.unknown_object`` first, because keeping it would
    publish an object the standard refuses and dropping it would be silent.
    """

    model_config = ConfigDict(extra="allow")

    type: str
    id: str
    spec_version: Literal["2.1"] = "2.1"
    defanged: bool | None = None
    object_marking_refs: list[str] = Field(default_factory=list)
    granular_markings: list[dict[str, Any]] = Field(default_factory=list)
    extensions: dict[str, Any] | None = None


class File(_Observable):
    """STIX 2.1 ``file`` observable, with every property the standard defines.

    The standard needs at least one of ``hashes`` and ``name``; a file with
    neither is a question the judge is asked (``stix.file_unidentified``), not
    a parse failure. An id the platform derives for its own image objects is
    derived from the name, as the standard derives a file's id from its
    identifying properties, so one image is one object in every export.
    """

    type: Literal["file"] = "file"
    id: str = ""
    hashes: dict[str, str] | None = None
    size: int | None = None
    name: str | None = None
    name_enc: str | None = None
    magic_number_hex: str | None = None
    mime_type: str | None = None
    ctime: str | None = None
    mtime: str | None = None
    atime: str | None = None
    parent_directory_ref: str | None = None
    contains_refs: list[str] = Field(default_factory=list)
    content_ref: str | None = None

    def model_post_init(self, __context: Any) -> None:
        if not self.id:
            key = json_canonical({"name": self.name} if self.name else {"hashes": self.hashes})
            self.id = f"file--{uuid.uuid5(SCO_NAMESPACE, key)}"


class Process(_Observable):
    """STIX 2.1 ``process`` observable, with every property the standard defines.

    A process has no ``name`` in STIX 2.1: the image it ran from is a ``file``
    it names by ``image_ref``.
    """

    type: Literal["process"] = "process"
    id: str = Field(default_factory=lambda: f"process--{_generate_uuid()}")
    is_hidden: bool | None = None
    pid: int | None = None
    created_time: str | None = None
    cwd: str | None = None
    command_line: str | None = None
    environment_variables: dict[str, str] | None = None
    opened_connection_refs: list[str] = Field(default_factory=list)
    creator_user_ref: str | None = None
    image_ref: str | None = None
    parent_ref: str | None = None
    child_refs: list[str] = Field(default_factory=list)


# What the sample's lineage rule says of a process observable of the export it
# leaves out of the sample's tree (``reporting.renderers.stix_renderer``), as
# the report's network rows say it of a flow's process: ``false`` under
# ``SAMPLE_TREE_PROPERTY`` for one outside the tree
# (``sandbox_report.SAMPLE_TREE_KEY``). A process of the tree carries nothing.
# ``LINEAGE_DISPUTED_PROPERTY`` stands only in a bundle exported while a
# process could be disputed. The platform's own: a judge's object never
# carries either (``judge_postprocess.PLATFORM_ONLY_PROPERTIES``).
SAMPLE_TREE_PROPERTY = "x_malspark_sample_process_tree"
LINEAGE_DISPUTED_PROPERTY = "x_malspark_lineage_disputed"


def undefined_properties(obj: dict[str, Any]) -> list[str]:
    """The properties a judge-written object carries that its type does not define.

    Asked of the observables this bundle holds, whose models declare every
    property the standard defines, and of observed-data for the one property
    2.1 deprecated: ``objects``, the embedded dictionary the model no longer
    reads. A custom ``x_`` property is the writer's own and is kept. Anything
    listed here would be lost at validation, so the caller sets the object
    aside with a record instead.
    """
    kind = str(obj.get("type") or "")
    if kind == "observed-data":
        return ["objects"] if "objects" in obj else []
    models: dict[str, type[BaseModel]] = {"file": File, "process": Process}
    model = models.get(kind)
    if model is None:
        return []
    return [key for key in obj if key not in model.model_fields and not key.startswith("x_")]


def json_canonical(value: Any) -> str:
    """The canonical JSON a derived observable id is computed over."""
    import json as _json

    return _json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class Note(STIXObject):
    """STIX 2.1 Note — wraps the LLM-generated executive summary.

    It also carries the fallback record of a bundle with no ``malware`` object.
    The two ``x_malspark_`` properties are the same ones :class:`Malware` carries
    and they say the same things: that this bundle came off the degraded path,
    and which technique ids appeared in the model's raw text and in no evidence
    claim, recorded and not emitted. A verdict that is not Malware has no
    malware object to hang them on, and dropping them there would have made the
    record depend on the verdict.
    """

    type: Literal["note"] = "note"
    id: str = Field(default_factory=lambda: f"note--{_generate_uuid()}")
    abstract: str | None = None
    content: str
    object_refs: list[str] = Field(default_factory=list)
    x_malspark_degraded_path: bool | None = None
    x_malspark_model_only_technique_ids: list[str] | None = None


class Report(STIXObject):
    """STIX 2.1 Report — the top-level container linking every SDO in this analysis."""

    type: Literal["report"] = "report"
    id: str = Field(default_factory=lambda: f"report--{_generate_uuid()}")
    name: str
    description: str | None = None
    report_types: list[str] = Field(default_factory=lambda: ["malware"])
    published: datetime = Field(default_factory=get_utcnow)
    object_refs: list[str] = Field(default_factory=list)


# The TLP 2.0 marking definitions, as the STIX extension for TLP 2.0 publishes
# them: one fixed id per level, the same in every producer's bundle, so a
# consumer reads the level from the id alone. Keyed by the report's TLP level.
TLP_EXTENSION_ID = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"
TLP_MARKING_IDS = {
    "CLEAR": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "GREEN": "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    "AMBER": "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
    "AMBER_STRICT": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
    "RED": "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
}
# The level's word in the extension (``tlp_2_0``), lower case: ``amber+strict``.
TLP_WORDS = {
    "CLEAR": "clear",
    "GREEN": "green",
    "AMBER": "amber",
    "AMBER_STRICT": "amber+strict",
    "RED": "red",
}
_TLP_CREATED = datetime(2022, 10, 1, tzinfo=UTC)


def tlp_name(level: str) -> str | None:
    """The TLP 2.0 name of a report's level (``TLP:AMBER+STRICT``), or ``None`` for no level."""
    word = TLP_WORDS.get(str(level or "").strip().upper())
    return f"TLP:{word.upper()}" if word else None


class MarkingDefinition(_SpecConformantModel):
    """A STIX 2.1 marking definition: here, one of the TLP 2.0 levels (``tlp_marking``)."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["marking-definition"] = "marking-definition"
    spec_version: Literal["2.1"] = "2.1"
    id: str
    created: datetime
    name: str
    extensions: dict[str, Any]

    @field_serializer("created")
    def _created_as_published(self, value: datetime) -> str:
        """``created`` as the extension writes it, milliseconds and all: ``…T00:00:00.000Z``.

        The object is the standard's own; a consumer comparing it with the
        published one byte for byte finds the same object.
        """
        stamp = value.astimezone(UTC)
        return f"{stamp:%Y-%m-%dT%H:%M:%S}.{stamp.microsecond // 1000:03d}Z"


class Directory(_SpecConformantModel):
    """A STIX 2.1 ``directory`` observable: the folder of a process image the export writes.

    The export's own, and outside the union a judge's answer is read with, as
    the marking definition is: a judge's ``directory`` is set aside as before.
    Its id is derived from its path, as the standard derives a directory's id
    from its identifying property, so one folder is one object in a bundle.
    """

    model_config = ConfigDict(extra="forbid")

    type: Literal["directory"] = "directory"
    spec_version: Literal["2.1"] = "2.1"
    id: str = ""
    path: str

    def model_post_init(self, __context: Any) -> None:
        if not self.id:
            self.id = f"directory--{uuid.uuid5(SCO_NAMESPACE, json_canonical({'path': self.path}))}"


def tlp_marking(level: str) -> MarkingDefinition | None:
    """The TLP 2.0 marking definition of a report's level, as the extension writes it."""
    key = str(level or "").strip().upper()
    if key not in TLP_MARKING_IDS:
        return None
    return MarkingDefinition(
        id=TLP_MARKING_IDS[key],
        created=_TLP_CREATED,
        name=str(tlp_name(key)),
        extensions={
            TLP_EXTENSION_ID: {"extension_type": "property-extension", "tlp_2_0": TLP_WORDS[key]}
        },
    )


# ---------------------------------------------------------------------------
# Bundle — updated to include ConfidenceAnnotatedRelationship + extended SDOs
# ---------------------------------------------------------------------------

# Discriminated union: Pydantic resolves ambiguity between Relationship and
# ConfidenceAnnotatedRelationship via the presence of x_malspark_confidence.
# Extended SDOs (Identity/ObservedData/Note/Report) are appended — judge's
# minimal bundle continues to validate because every member is still
# left-to-right resolvable by the union.
_BundleObject = (
    Indicator
    | Malware
    | ConfidenceAnnotatedRelationship
    | Relationship
    | AttackPattern
    | Identity
    | ObservedData
    | Note
    | Report
    | Process
    | File
)


def bundle_model_for(kind: str) -> type[BaseModel] | None:
    """The model a bundle object of ``kind`` is read with, the union's own choice.

    For a caller that reads one object on its own before the whole bundle is
    read, so one object's failure is that object's and not the bundle's. The
    first member of the union declaring the type answers, which is the
    annotated relationship for ``relationship``.
    """
    import typing

    for member in typing.get_args(_BundleObject):
        field = member.model_fields.get("type")
        if field is not None and kind in typing.get_args(field.annotation):
            return typing.cast(type[BaseModel], member)
    return None


class FallbackVerdict(_SpecConformantModel):
    """The verdict a bundle carries when the judge did not express one.

    ``source`` is the whole point. ``extracted`` means the judge answered with
    text and this decision was read out of that text, so it is still the
    model's word. ``pipeline`` means there was no answer to read — a timeout —
    and the decision is this pipeline's own conservative one. Either way the
    bundle's object set follows the decision rather than deciding it, which is
    how a judge that never answered came to produce "Malware".
    """

    decision: str
    source: Literal["extracted", "pipeline"]
    # The technique ids that appeared in the model's raw text and in no
    # evidence claim, recorded and not emitted. The same record the fallback's
    # malware object or note carries, kept here on every fallback, because a
    # bundle with nothing for a note to name has no note to carry it.
    model_only_technique_ids: list[str] | None = None
    # The judge's own text the fallback's note carries, kept here when the
    # bundle holds nothing for a note to name and so writes no note.
    reasoning: str | None = None


class TechniqueDecision(_SpecConformantModel):
    """The judge's word on one technique it was asked about: keep or drop, and why."""

    technique_id: str
    decision: Literal["keep", "drop"]
    # The judge's reason as it wrote it, whole.
    reason: str = ""
    # The ledger entry a keep names and the row of it, copied by the judge as it
    # wrote it: never printed as the entry's own text. A keep whose row fails the
    # check (``extractors.act_rows``) keeps the judge's words and carries the
    # check's code and finding; one that stands on a row the check could not
    # settle (its place in the entry, or its kind) carries the finding alone. Each
    # is left out of the serialised decision when empty, so one written before it
    # existed dumps as it did.
    evidence_id: str = Field(default="", exclude_if=lambda value: not value)
    row: str = Field(default="", exclude_if=lambda value: not value)
    declined_by_check: str = Field(default="", exclude_if=lambda value: not value)
    check_finding: str = Field(default="", exclude_if=lambda value: not value)


class CheckedDecision(_SpecConformantModel):
    """The judge's word on a technique an agent checked that nothing carried: map or decline.

    A technique an entry's call arguments or a tool answer's declared
    technique field named that no final claim, finding or bundle object
    carried (``capability_matrix.checked_technique_questions``). A map names
    the ledger entries the technique rests on (``evidence_ids``) and is
    checked as an analyst's claim of it is; one that fails a check is recorded
    as ``decline`` with the check's code (``declined_by_check``) and finding
    (``check_finding``), the judge's own entries and reason kept beside them.
    ``evidence_id`` and ``row`` are the one entry and row a map names, as on a
    :class:`TechniqueDecision`.
    Kept apart from :class:`TechniqueDecision`, whose words an earlier reader
    of the review knows, so such a reader still reads every keep and drop.
    """

    technique_id: str
    decision: Literal["map", "decline"]
    # The judge's reason as it wrote it, whole.
    reason: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    declined_by_check: str = ""
    check_finding: str = ""
    evidence_id: str = Field(default="", exclude_if=lambda value: not value)
    row: str = Field(default="", exclude_if=lambda value: not value)


class TechniqueReview(_SpecConformantModel):
    """The judge's answer to the one question asked after its verdict.

    The techniques an analyst claimed that the judge's bundle does not carry,
    and the ones named only on a finding, are put to the judge once, together:
    keep or drop, with a reason; the ones an agent checked or a tool's answer
    named that nothing carries go in the same question, to map to the ledger
    entries they rest on or to decline. ``asked`` is every technique in that question
    and ``decisions`` (``checked_decisions`` for a checked one) what the answer
    said of each; a technique it said nothing
    of is not decided. ``unanswered`` says why there is no answer at all — the
    question timed out, failed, was not asked, or was answered in no line the
    form names — and then nothing is withheld for it but a technique of
    ``foreign``, which stands only on a keep.
    """

    asked: list[str] = Field(default_factory=list)
    decisions: list[TechniqueDecision] = Field(default_factory=list)
    unanswered: str | None = None
    # The techniques the question would have named and did not, each with
    # "not asked: <reason>": an id the catalogue rejects or the sample cannot
    # host, which the report does not publish whatever the answer.
    not_asked: dict[str, str] = Field(default_factory=dict)
    # The notice the question carried when its evidence did not fit the
    # model's window whole, as the judge read it.
    shortened: str | None = None
    # The techniques asked with the ATT&CK check's finding that no claim
    # naming them describes them, each with that finding as the question
    # showed it; the report says it only of a technique the judge dropped, as
    # what the judge was asked after.
    undescribed: dict[str, str] = Field(default_factory=dict)
    # The techniques the question put to the judge with the fact that only
    # processes outside the sample's tree stand behind them, each with that
    # fact. One is published only on the judge's keep; a question that was
    # never put lists none here. Left out of the serialised review when empty.
    foreign: dict[str, str] = Field(default_factory=dict, exclude_if=lambda value: not value)
    # The techniques asked as checked by an agent or named by a tool's answer
    # and carried by nothing, each with where the question said it was seen.
    # Left out of the serialised review when empty, so a review written before
    # it existed dumps as it did.
    checked: dict[str, str] = Field(default_factory=dict, exclude_if=lambda value: not value)
    # What the answer said of each checked technique: map or decline. Left out
    # of the serialised review when empty, and a field of its own, so a reader
    # that predates it reads the keeps and drops and passes over it.
    checked_decisions: list[CheckedDecision] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # Whether the question asked for the row that shows each technique: a keep
    # is then published on such a row alone, and a technique the answer leaves
    # out is not published. A review written before the question asked for one
    # says nothing here, dumps as it did, and its keeps stay published.
    rows_asked: bool = Field(default=False, exclude_if=lambda value: not value)
    # The techniques whose decision could not be read out of an answer that was
    # cut at the output limit or whose JSON is broken: each stands as one of a
    # question that had no answer, never as one the judge left out.
    unread: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    # The techniques the answer decides and a later part of it, not read for
    # certain, decides otherwise: each stands as decided, and its row says so.
    contradicted: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    # Of the techniques the question had no answer for, or none that could be
    # read, the ones no entry cited for which holds a row that can show an act:
    # those are not published, and the others are, marked as not confirmed.
    without_a_row: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)

    def decision_for(self, technique_id: str) -> TechniqueDecision | CheckedDecision | None:
        """What the answer said of ``technique_id``, or ``None`` when it said nothing."""
        wanted = str(technique_id or "").strip().upper()
        found: list[TechniqueDecision | CheckedDecision] = [
            *self.decisions,
            *self.checked_decisions,
        ]
        return next((d for d in found if d.technique_id.upper() == wanted), None)


# The bundle property the judge's answer about those techniques is kept in.
TECHNIQUE_REVIEW_PROPERTY = "x_malspark_technique_review"


class EarlierRun(_SpecConformantModel):
    """What an earlier run on this sample reported, as this run's agents were shown it.

    Hypotheses, never evidence (``long_term_memory.earlier_run_block``): a
    recorded fact that decides nothing. A technique listed here that no source
    of this run stands behind carries a note saying so
    (``capability_matrix.EARLIER_RUN_UNSUPPORTED_NOTE``) and is published or
    not by the same rules as without the record.
    """

    sample_id: str
    techniques: list[str] = Field(default_factory=list)
    # The day the earlier run's case was stored, ``YYYY-MM-DD`` in UTC.
    stored: str = ""


# The bundle property the earlier run on this sample is kept in.
EARLIER_RUN_PROPERTY = "x_malspark_earlier_run"


class SimilarCase(_SpecConformantModel):
    """One similar case of another sample, as the judge was shown its techniques."""

    sample_id: str
    techniques: list[str] = Field(default_factory=list)


class SimilarCases(_SpecConformantModel):
    """The similar cases of other samples whose techniques the judge was shown.

    Weighted priors, never evidence (``judge_agent.JudgeAgent._memory_block``):
    a recorded fact that decides nothing. A technique listed here that no
    source of this run stands behind carries a note saying so
    (``capability_matrix.SIMILAR_CASE_UNSUPPORTED_NOTE``) and is published or
    not by the same rules as without the record.
    """

    cases: list[SimilarCase] = Field(default_factory=list)


# The bundle property the similar cases the judge was shown are kept in.
SIMILAR_CASES_PROPERTY = "x_malspark_similar_cases"

# The run facts the judge's stored bundle keeps and no other bundle carries:
# the earlier run and the similar cases name other runs' samples, so a
# bundle stored as the report's is written without them.
JUDGE_ONLY_PROPERTIES = (EARLIER_RUN_PROPERTY, SIMILAR_CASES_PROPERTY)


class Bundle(_SpecConformantModel):
    """STIX 2.1 Bundle container for transferring multiple objects.

    The objects list accepts both plain Relationship and
    ConfidenceAnnotatedRelationship. Pydantic resolves the union left-to-right
    so ConfidenceAnnotatedRelationship (with extra fields) is tried first.
    """

    type: Literal["bundle"] = "bundle"
    id: str = Field(default_factory=lambda: f"bundle--{_generate_uuid()}")
    # A marking definition (``tlp_marking``) and a process image's directory are
    # the export's own and outside the union a judge's answer is read with: a
    # judge's is set aside as before.
    objects: list[_BundleObject | MarkingDefinition | Directory] = Field(default_factory=list)
    # Severity, malware category and family attribution, as the judge answered
    # them. A STIX custom property (``x_`` prefixed, per the spec's extension
    # rule) rather than three bare bundle fields, because the Bundle's property
    # set is defined by STIX 2.1 and a validator reads it strictly. ``None``
    # when the judge did not produce one, which the report prints as such.
    x_malspark_assessment: JudgeAssessment | None = None
    # Set only on a bundle this pipeline built because the judge's answer was
    # not a bundle. ``None`` on every bundle a judge actually produced, and a
    # reader that wants the verdict asks ``pipeline.outcome.decide_from_bundle``
    # rather than counting objects.
    x_malspark_fallback_verdict: FallbackVerdict | None = None
    # The judge's answer to the question asked after its verdict about the
    # techniques its bundle does not carry (:class:`TechniqueReview`). ``None``
    # when there was nothing to ask. Never exported: the export is built from
    # the objects.
    x_malspark_technique_review: TechniqueReview | None = None
    # What an earlier run on this sample reported, as the run's agents were
    # shown it (:class:`EarlierRun`). ``None`` when there was none. Set by the
    # platform on every bundle and never exported, as the review is.
    x_malspark_earlier_run: EarlierRun | None = None
    # The similar cases of other samples whose techniques the judge was shown
    # (:class:`SimilarCases`). ``None`` when there were none. Set by the
    # platform on every bundle; never exported and never in the report's
    # bundle (:data:`JUDGE_ONLY_PROPERTIES`), as the earlier run is.
    x_malspark_similar_cases: SimilarCases | None = None

    def confidence_annotated_relationships(self) -> list[ConfidenceAnnotatedRelationship]:
        """Return only the ConfidenceAnnotatedRelationship objects in this bundle."""
        return [obj for obj in self.objects if isinstance(obj, ConfidenceAnnotatedRelationship)]

    def mean_relationship_confidence(self) -> float | None:
        """Compute mean confidence across all annotated relationships.

        Returns None if no relationship states a confidence.
        """
        stated = [
            number
            for r in self.confidence_annotated_relationships()
            if (number := stated_confidence(r.x_malspark_confidence)) is not None
        ]
        if not stated:
            return None
        return sum(stated) / len(stated)


def _bundle_object_types() -> frozenset[str]:
    """Every ``type`` the union above accepts, read off the union itself.

    Read rather than listed, so a member added to ``_BundleObject`` is known
    here without anybody remembering to say so twice. The caller is the pass
    that sets aside an object the Bundle cannot hold, and a stale list there
    would throw away an object the schema would have taken.
    """
    import typing

    found: set[str] = set()
    for member in typing.get_args(_BundleObject):
        field = member.model_fields.get("type")
        if field is None:
            continue
        found.update(str(value) for value in typing.get_args(field.annotation))
    return frozenset(found)


# The STIX types a ``Bundle`` can hold. Anything else inside ``objects`` fails
# the whole bundle, which is why one misplaced extension object used to cost a
# judge's twenty-five-object answer.
BUNDLE_OBJECT_TYPES: frozenset[str] = _bundle_object_types()

# The bundle's own extension property, and the only ``type`` value the lift
# pass recognises as something that belongs beside ``objects`` rather than in
# it. The judge is asked for it at the top level and writes it inside the list
# often enough to have cost two live runs their bundles.
ASSESSMENT_PROPERTY = "x_malspark_assessment"
