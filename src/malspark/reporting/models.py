"""Pydantic models for the comprehensive malware analysis report.

``MalwareReport`` is the single source of truth: every CLI/API/UI consumer
reads from this shape. Extractors fill the deterministic fields, the
``NarrativeAgent`` fills the LLM-written narrative fields, and the renderers
(markdown / STIX / MISP / JSON) consume the whole structure.

Design notes:

- All collections default to empty containers (``Field(default_factory=...)``)
  so the report is always serialisable even when sandbox/static data is
  partial. Optional structural blocks (``static``, ``dynamic``, ``network``)
  are ``None`` when the matching data source was unavailable.
- ``ProcessNode`` is recursive — ``ProcessNode.model_rebuild()`` is called at
  module import time so Pydantic can resolve the forward reference.
- ``schema_version`` is a string literal — bumping it signals a breaking
  change to consumers (DB migration may be required).
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Annotated, Any, Literal, get_args

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PrivateAttr,
    SerializerFunctionWrapHandler,
    ValidatorFunctionWrapHandler,
    WrapValidator,
    model_serializer,
    model_validator,
)
from pydantic.json_schema import SkipJsonSchema

from malspark.core.reputation import ReputationRecord
from malspark.reporting.own_texts import OwnTexts
from malspark.reporting.publish_parts import PublishAnswer
from malspark.reporting.recorded_events import RunRecords
from malspark.schemas.stix_models import get_utcnow

# ---------------------------------------------------------------------------
# Shared base configuration
# ---------------------------------------------------------------------------

# We deliberately allow forward-compatible extra fields on top-level reports
# (so downstream consumers do not crash when we add new sections), but inner
# building blocks use ``extra="forbid"`` to catch extractor bugs early.
_STRICT_CONFIG = ConfigDict(extra="forbid")
_PERMISSIVE_CONFIG = ConfigDict(extra="ignore")


# ---------------------------------------------------------------------------
# Severity & Identification
# ---------------------------------------------------------------------------


class SeverityAssessment(BaseModel):
    """The judge's severity rating, with its rationale and the affected platforms."""

    # Permissive on purpose: every report stored before the score was dropped
    # carries ``overall_score``, a number the builder derived from the rating
    # and no model ever stated. The key is ignored on load rather than kept as
    # a field nothing writes.
    model_config = _PERMISSIVE_CONFIG

    rating: Literal["Critical", "High", "Medium", "Low", "Informational"] = "Informational"
    business_impact: str = ""
    affected_platforms: list[str] = Field(default_factory=list)
    likely_targets: list[str] = Field(default_factory=list)


class FileHashes(BaseModel):
    """Cryptographic and fuzzy hashes for the sample under analysis."""

    model_config = _STRICT_CONFIG

    md5: str | None = None
    sha1: str | None = None
    sha256: str
    sha512: str | None = None
    imphash: str | None = None
    ssdeep: str | None = None
    tlsh: str | None = None


class SignatureInfo(BaseModel):
    """Digital-signing metadata extracted from PE / ELF / etc."""

    model_config = _STRICT_CONFIG

    is_signed: bool = False
    signer_subject: str | None = None
    signer_issuer: str | None = None
    # SHA-1 over the signer certificate, which is how Windows, VirusTotal and
    # every signing-certificate feed name one. The identifier the subject and
    # issuer above were read from.
    signer_thumbprint: str | None = None
    # The first and the last moment the certificate states for itself, ISO in UTC. Nothing
    # was verified: they do not say whether the certificate or the signature holds.
    signer_not_before: str | None = Field(default=None, exclude_if=lambda value: value is None)
    signer_not_after: str | None = Field(default=None, exclude_if=lambda value: value is None)
    signature_valid: bool | None = None
    # The pack's ``signing_info`` entry these facts were read from; without one
    # ``is_signed=False`` says only that no check looked.
    evidence_id: str | None = None
    # Why a check that looked could not tell: the file, or the part of it a
    # signature stands in, could not be read. No entry is named beside it.
    not_checked: str | None = None


# Canonical platform vocabulary. Used by SampleIdentity, the Sigma and YARA
# scanning tools, and the FP linter. "multi" is for samples
# that don't bind to one OS (a JAR, a macro document, a PDF). "unknown" is the
# conservative default when magic bytes don't identify the format and the
# sandbox couldn't disambiguate either.
#
# The type is a plain ``str`` rather than a Literal: routing must never refuse
# a sample because its platform is not in a closed set, so an operator's own
# vocabulary passes through and only degrades the rule filtering that reads it.
# ``KNOWN_PLATFORMS`` is what the inference layer emits and what the UI labels.
Platform = str

KNOWN_PLATFORMS: tuple[str, ...] = (
    "windows",
    "linux",
    "macos",
    "android",
    "ios",
    "multi",
    "unknown",
)


class SampleIdentity(BaseModel):
    """Everything needed to uniquely identify the sample on disk and in CTI."""

    model_config = _STRICT_CONFIG

    hashes: FileHashes
    file_name: str | None = None
    file_size_bytes: int = 0
    file_type: str = "unknown"
    # The canonical platform inferred from file_type with sandbox fallback.
    # Drives Sigma and YARA rule filtering, and the FP linter's check that a
    # reported technique can run on this sample at all.
    platform: Platform = "unknown"
    mime_type: str | None = None
    magic_bytes: str = ""  # hex string of first 16 bytes
    compile_timestamp: datetime | None = None
    language_or_compiler: str | None = None
    signing: SignatureInfo = Field(default_factory=SignatureInfo)
    # What the format tool read out of the header, stated as facts beside the
    # file type: the machine it was built for, whether it is a library, and
    # the names the binary gives itself. A DLL carrying an ``.exe`` name is a
    # fact a reader needs before they try to run it, and the export
    # directory's own name is often the family's internal one. ``None`` when
    # no format tool answered, on a report stored before these existed too.
    architecture: str | None = None
    is_dll: bool | None = None
    internal_name: str | None = None
    export_name: str | None = None
    # The entry each fact above was read from, by the fact's name (``md5``, ``size``,
    # ``file_type``, ``architecture`` …). A fact the router computed or the submission
    # states names none. Left out of the dump when empty, as on a report stored before
    # the field existed.
    facts_from: dict[str, str] = Field(default_factory=dict, exclude_if=lambda value: not value)


# ---------------------------------------------------------------------------
# Static analysis
# ---------------------------------------------------------------------------


class PESection(BaseModel):
    """One PE section row (``.text``, ``.data``, ``.rsrc``, ...)."""

    model_config = _STRICT_CONFIG

    name: str
    virtual_address: str  # hex string, e.g. "0x1000"
    virtual_size: int = 0
    raw_size: int = 0
    # File offset of this section's raw data. Needed to locate the overlay —
    # everything past the last section's raw end, which is where a dropper's
    # appended payload lives and which no section header describes.
    raw_offset: int = 0
    entropy: float = 0.0
    characteristics: str = ""
    is_suspicious: bool = False  # high entropy or RWX flags


class ImportRow(BaseModel):
    """Single DLL→function import row."""

    # Permissive on purpose: a report written while the extractor labelled
    # imports carries ``is_suspicious`` and ``category`` on every row. Those
    # keys are ignored on load rather than kept as fields nothing writes; what
    # an import means is stated by the pack's ``api_capability`` entry now.
    model_config = _PERMISSIVE_CONFIG

    dll: str
    function: str


class StringIOC(BaseModel):
    """A static string that looks like an indicator of compromise."""

    model_config = _STRICT_CONFIG

    value: str
    kind: Literal[
        "url",
        "ip",
        "registry",
        "path",
        "mutex",
        "domain",
        "email",
        "command",
        # Leaked credentials (API keys, tokens, private-key headers) and
        # cryptocurrency addresses. Typed rather than dumped into "other"
        # because build_consolidated_iocs and the STIX renderer both filter by
        # kind, so an untyped indicator is silently absent from the IOC table
        # and the exported bundle — the two places a responder would look.
        "secret",
        "crypto_wallet",
        "other",
    ]
    notes: str | None = None
    # The longer token the string sweep cut this value out of, as much of it
    # as a refusal quotes (``tools.strings.token_cuts``): the value is no whole
    # value of the file, and only an observation that holds it as a whole
    # token confirms it. Recorded by the build from the sample's own text (no
    # tool answer carries it); ``None`` for a value that stands whole or a
    # build without the sample, and then left out of the dump, so a stored
    # report reads and dumps as it did.
    cut_from: str | None = Field(default=None, exclude_if=lambda value: value is None)
    # The ledger entry whose answer holds this row, where the build read the row
    # from one (``ledger_projection``): what a refusal names as the row's source.
    # ``None`` for a producer that does not record it, and then left out of the
    # dump, so a stored report reads and dumps as it did.
    entry: str | None = Field(default=None, exclude_if=lambda value: value is None)


class ExportRow(BaseModel):
    """One exported symbol as the export directory states it."""

    model_config = _STRICT_CONFIG

    name: str
    ordinal: int | None = None
    # Hex string, e.g. ``"0x3ce4"``. Printed beside the name because several
    # exports sharing one address is itself a finding a reader should see.
    rva: str | None = None


class DirectedText(BaseModel):
    """One phrase group of the directed-text families the sample carries.

    As the triage pack's directed-text pass recorded it
    (``analysis.directed_text``): the family, the normalised phrase in the
    pack's quoted-data form (escaped, never raw), how many times it stands,
    where it first stands (a file offset with its byte length, encoding and
    region, or the place in the source that recovered it, every part held
    escaped), how it was disguised, how many of its matches stand inside a
    chat template structure of their own text, and the ledger entry. Every
    match is counted as a finding either way. It is evidence about the
    sample and moves no verdict by itself.
    """

    model_config = _STRICT_CONFIG

    family: str
    text: str
    count: int = 1
    where: str = ""
    disguises: list[str] = Field(default_factory=list)
    inside_template: int = 0
    evidence_id: str = ""


class StaticAnalysis(BaseModel):
    """Findings from binary parsing / disassembly (no execution)."""

    model_config = _STRICT_CONFIG

    sections: list[PESection] = Field(default_factory=list)
    imports: list[ImportRow] = Field(default_factory=list)
    # The delay-load import table, as the format tool read it beside
    # ``imports``: a binary that resolves its APIs through ``.didat`` imports
    # them as surely. Kept apart, so the import table every surface prints is
    # unchanged; left out of the dump when empty, as on a report stored before
    # the field existed.
    delay_imports: list[ImportRow] = Field(default_factory=list, exclude_if=lambda value: not value)
    # Why the import tables read may hold part of the binary's imports, one
    # note per answer that read them, when no answer read them whole: shortened,
    # saying itself truncated, or reading the import directory as damaged.
    # Empty when an answer read them whole, and then left out of the dump.
    imports_partial: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    # Said when the section table was not read whole: an ELF whose compressed
    # sections would inflate past the platform's sample upload cap stops there
    # (``extractors.pe_extractor.ELF_SECTIONS_STOPPED``).
    sections_partial: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    exports: list[str] = Field(default_factory=list)
    # The same exports with their ordinal and address, when the format tool
    # reported them. ``exports`` stays the plain list every older consumer and
    # every stored report reads.
    export_rows: list[ExportRow] = Field(default_factory=list)
    # The permissions an Android package declares in its manifest: what its
    # author asked the platform for. Never exports, which a package has none
    # of. Empty for every other format, and then left out of the dump.
    permissions: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    interesting_strings: list[StringIOC] = Field(default_factory=list)
    embedded_resources: list[dict[str, Any]] = Field(default_factory=list)
    packer_hint: str | None = None
    # Ranked packer/protector identifications: {name, kind, confidence, method,
    # evidence}. `packer_hint` is the display string derived from the top row.
    # The list exists because a *confidence* is what downstream needs — the
    # T1027 over-claim cap keys on "is this really packed", and a bare
    # non-None string cannot answer that.
    packer_matches: list[dict[str, Any]] = Field(default_factory=list)
    # Whether an answer of the run looked for a packer's signatures, and whether
    # one read the import tables: what an empty list above says nothing about.
    # Left out of the dump when unset, as on a report stored before they existed.
    packer_checked: bool = Field(default=False, exclude_if=lambda value: not value)
    imports_read: bool = Field(default=False, exclude_if=lambda value: not value)
    # The linker's debug PDB path, e.g.
    # ``E:\build-dir\CODRU-CL23M-SOURCES\bin\Win32\Release\BdUserHost.pdb``.
    # One field carrying the build machine's layout, the internal project name,
    # the architecture and the build configuration — and the internal name is
    # often the family's own before the industry picked one.
    pdb_path: str | None = None
    obfuscation_indicators: list[str] = Field(default_factory=list)
    # The entries each table above was read from, by the table's name (``sections``,
    # ``imports``, ``exports``, ``permissions``, ``packer``, ``pdb_path``): of the
    # answers that list one row alike, the first. Left out of the dump when empty,
    # as on a report stored before the field existed.
    rows_from: dict[str, list[str]] = Field(
        default_factory=dict, exclude_if=lambda value: not value
    )
    # {behaviour_category: count} over the import table, as the knowledge table
    # stated it when the triage pack asked (``tools.knowledge.api_capability``).
    # ``api_capabilities_evidence_ids`` names the ledger entries it was counted
    # from, so the profile line in the report points at rows a reader can open.
    api_capabilities: dict[str, int] = Field(default_factory=dict)
    api_capabilities_evidence_ids: list[str] = Field(default_factory=list)
    # The same profile over the names the run resolved at runtime from stored
    # values rather than read in the import table (``resolve_api_hashes``),
    # counted apart so a function the program looks up at runtime is never
    # printed as an import; empty on a report stored before the field existed.
    api_capabilities_resolved: dict[str, int] = Field(default_factory=dict)
    api_capabilities_resolved_evidence_ids: list[str] = Field(default_factory=list)
    # The names each count of the three profiles counts, by the profile's field and its
    # category; left out of the dump when empty, as on a report stored before it existed.
    api_capability_names: dict[str, dict[str, list[str]]] = Field(
        default_factory=dict, exclude_if=lambda value: not value
    )
    # The same profile over the names the catalogue was asked about that the import
    # table, read whole, does not list and no resolution gave. Left out of the dump
    # when empty, as on a report stored before the field existed.
    api_capabilities_unlisted: dict[str, int] = Field(
        default_factory=dict, exclude_if=lambda value: not value
    )
    api_capabilities_unlisted_evidence_ids: list[str] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # {behaviour_category: share of a named benign corpus the category appears
    # on}, recorded from the same answer. A count of imports in a category is
    # not a fact about the sample until a reader knows that ``execution`` is on
    # 93.5% of ordinary Windows software and ``keylogging`` on 4.0%; a profile
    # line without it is the last place this layer prints a number with nothing
    # to weigh it against. ``api_capability_corpus`` names what the shares are
    # of, once, because the same sentence under eight categories is eight
    # copies of one fact. Empty on a report stored before the field existed,
    # and the surfaces then print the counts alone as they always did.
    api_capability_rates: dict[str, float] = Field(default_factory=dict)
    api_capability_corpus: str = ""
    # The audit trail behind a rule-derived technique: one row per rule that
    # fired over the import table — capa's, or the knowledge table's technique
    # rules — with the imports or namespaces that evidenced it and, for the
    # pack's rows, the ledger id. Without this a reader sees a technique in the
    # report and has no way to check the reasoning.
    api_technique_hits: list[dict[str, Any]] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Dynamic behaviour
# ---------------------------------------------------------------------------


class TaggingSignature(BaseModel):
    """A sandbox signature of one detonation whose own technique ids credit a published technique.

    ``name`` is the signature's as the sandbox gave it; ``technique_id`` the
    id among its own that credits the technique: the technique's, a
    sub-technique's, its parent's, or one the vendored ATT&CK table says was
    revoked in favour of one of these, which ``revoked_by`` then names.
    ``sample_process_tree`` is the side the signature's hits in that
    detonation state (``dedupe.side_of_hits``); ``None``, and left out of a
    dump, where they state none.
    """

    model_config = _STRICT_CONFIG

    name: str
    technique_id: str
    revoked_by: str | None = Field(default=None, exclude_if=lambda value: value is None)
    sample_process_tree: bool | None = Field(default=None, exclude_if=lambda value: value is None)


class ObservedIn(BaseModel):
    """One detonation of the sample a row was observed in, and the launch it was made with.

    ``detonation`` is ``d1`` for the job's own and ``d2``, ``d3``… for each
    further one an agent asked for (``providers.detonation``);
    ``launched_with`` is a further detonation's launch arguments, ``None``
    for the job's own, whose launch the report's Sandbox sentence states.
    ``signatures`` is set on a published technique's mark only: the
    signatures of that detonation that tag it (``detonation_marks``); empty,
    and left out of a dump, on every other row and on a mark stored before it
    was recorded.
    """

    model_config = _STRICT_CONFIG

    detonation: str
    launched_with: str | None = Field(default=None, exclude_if=lambda value: value is None)
    signatures: list[TaggingSignature] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )


# Which detonations a row was observed in, where a further detonation an agent
# asked for observed it: every detonation that did, the job's own first.
# Empty, and left out of a dump, for a row only the job's own detonation
# observed, so a run with one detonation dumps as it always did.
def _observed_in() -> Any:
    return Field(default_factory=list, exclude_if=lambda value: not value)


# The entries a row the platform fills was read from, the first of the answers that list it
# alike, of each detonation it was observed in. Empty, and left out of a dump, where the
# reader had no entry for it and on a report stored before the rows named theirs.
def _row_entries() -> Any:
    return Field(default_factory=list, exclude_if=lambda value: not value)


class ProcessNode(BaseModel):
    """A node in the process tree, recursively containing children."""

    model_config = _STRICT_CONFIG

    pid: int
    ppid: int = 0
    name: str = ""
    command_line: str = ""
    # Whether the process is in the sample's process tree, as the process view
    # states it (``sandbox_report.SAMPLE_TREE_KEY``). ``None``, and left out of
    # the dump, where the report does not say, as on a report stored before
    # the field existed.
    sample_process_tree: bool | None = Field(default=None, exclude_if=lambda value: value is None)
    children: list[ProcessNode] = Field(default_factory=list)
    injected_into: list[int] = Field(default_factory=list)
    # The task the report lists the process in, where it holds several whose
    # ids are each the task's own, and the guest's pid an answer of the run
    # states for it (``schemas.process_identity``). Left out of the dump when
    # not stated, as on a report stored before the fields existed.
    task: str = Field(default="", exclude_if=lambda value: not value)
    guest_pid: str = Field(default="", exclude_if=lambda value: not value)
    # Whether the process's image is the submitted file as the sandbox started
    # it, as the process view marks it (``sandbox_report.started_by_the_sandbox``):
    # its path is the sandbox's, not the sample's doing. Left out of the dump
    # when not marked, as on a report stored before the field existed.
    staged_by_sandbox: bool = Field(default=False, exclude_if=lambda value: not value)
    # The entry that lists the process, on a process of the job's own detonation; a
    # further detonation's name theirs apart (``further_detonations.entries_of``).
    evidence_ids: list[str] = _row_entries()

    @model_validator(mode="before")
    @classmethod
    def _without_the_sandbox_s_flag(cls, value: Any) -> Any:
        """A node stored with ``marked``, read without it: it may hold the sandbox's own flag.

        A report that states which of its detonations the platform launched
        reads the ones those trees hold first (:func:`_launch_marks_read`).
        """
        if isinstance(value, dict) and "marked" in value:
            return {key: held for key, held in value.items() if key != "marked"}
        return value


def _launch_marks_read(report: dict[str, Any]) -> dict[str, Any]:
    """A stored report whose launched detonations' ``marked`` processes state their place.

    In a detonation the platform started from a launcher of its own (an
    upload record of the run holds the launcher's record), a process row was
    marked by that record alone, never by the sandbox's flag: ``marked`` there
    is ``sample_process_tree: true``, whatever name the member was given. The
    job's own detonation's tree is ``process_tree``, a further one's its entry
    of ``detonation_trees``. The report itself is left as it came.
    """
    dynamic = report.get("dynamic")
    if not isinstance(dynamic, dict):
        return report
    from malspark.reporting.ledger_projection import FIRST_DETONATION
    from malspark.reporting.platform_names import uploads_of

    launched = {
        str(upload.get("detonation") or "") or FIRST_DETONATION: upload["launch_launcher"]
        for upload in uploads_of(report.get("run_summary"))
        if isinstance(upload.get("launch_launcher"), dict)
    }
    if not launched:
        return report
    read = dict(dynamic)
    if FIRST_DETONATION in launched:
        read["process_tree"] = _marks_stated(
            dynamic.get("process_tree"), launched[FIRST_DETONATION]
        )
    trees = dynamic.get("detonation_trees")
    if isinstance(trees, dict):
        read["detonation_trees"] = {
            name: _marks_stated(nodes, launched[name]) if name in launched else nodes
            for name, nodes in trees.items()
        }
    return {**report, "dynamic": read}


def _marks_stated(nodes: Any, launcher: Any) -> Any:
    """A stored tree's nodes, each ``marked`` one stating it is in the sample's tree.

    The launch record marked every process of the sample's, so of the others
    each one the listing settles states its side too
    (``sandbox_report.process_sides``), but for a script host whose attribution
    to the ``launcher`` of the record is not established
    (``sandbox_report.hosts_not_established``): of it nothing is said, as in a
    new run.
    """
    if not isinstance(nodes, list):
        return nodes
    from malspark.schemas.sandbox_report import hosts_not_established, process_sides

    out: list[Any] = []
    # (a stored node's list, the list its reading is written to)
    pending: list[tuple[list[Any], list[Any]]] = [(nodes, out)]
    while pending:
        held, into = pending.pop()
        for node in held:
            if not isinstance(node, dict):
                into.append(node)
                continue
            node = dict(node)
            if node.pop("marked", None) is True:
                node.setdefault("sample_process_tree", True)
            if isinstance(node.get("children"), list):
                children: list[Any] = []
                pending.append((node["children"], children))
                node["children"] = children
            into.append(node)
    roots = [root for root in out if isinstance(root, dict)]
    sides = process_sides(roots, whole=True)
    if sides:
        for host in hosts_not_established(roots, launcher):
            sides.pop(host, None)
    walked: list[Any] = [*out]
    while walked:
        node = walked.pop()
        if isinstance(node, dict):
            if id(node) in sides:
                node.setdefault("sample_process_tree", sides[id(node)])
            walked.extend(node.get("children") or [])
    return out


class RegistryMod(BaseModel):
    """One registry create/modify/delete observation from the sandbox."""

    model_config = _STRICT_CONFIG

    hive: Literal["HKLM", "HKCU", "HKCR", "HKU", "HKCC", "UNKNOWN"] = "UNKNOWN"
    key: str
    value_name: str | None = None
    operation: Literal["create", "modify", "delete", "query"] = "modify"
    new_value: str | None = None
    # The pids of the calls the sandbox recorded doing ``operation`` to the
    # key, where its report kept them: what attributes the key to the sample's
    # process tree. Empty when it named none, and then left out of the dump,
    # as on a report stored before the field existed.
    pids: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    evidence_ids: list[str] = _row_entries()


class SandboxSignature(BaseModel):
    """One CAPEv2 / Cuckoo signature hit with all its evidence marks."""

    model_config = _STRICT_CONFIG

    name: str
    description: str = ""
    # ``None`` where the sandbox gave no severity the report can read: unknown,
    # never 0 (a stored row that holds 0 reads as 0).
    severity: int | None = None
    technique_ids: list[str] = Field(default_factory=list)
    marks: list[str] = Field(default_factory=list)
    # The pids of the processes the sandbox saw the hit in, where its report
    # named them: what places a behaviour in one process of the tree. Empty
    # when it named none, and then left out of the dump, as on a report stored
    # before the field existed.
    pids: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    # How many processes the hit was seen in, where ``pids`` lists only the
    # first of them (``sandbox_tools.SIGNATURE_PIDS_SHOWN``);
    # 0, and left out of the dump, where ``pids`` lists them all.
    pids_total: int = Field(default=0, exclude_if=lambda value: not value)
    # Whether the hit is of a process of the sample's tree, where its row
    # states it (``sandbox_report.SAMPLE_TREE_KEY``). ``None``, and left out of
    # the dump, where the row does not say.
    sample_process_tree: bool | None = Field(default=None, exclude_if=lambda value: value is None)
    # The detonations the hit was observed in (``ObservedIn``).
    observed_in: list[ObservedIn] = _observed_in()
    evidence_ids: list[str] = _row_entries()


class IndicatorRecord(BaseModel):
    """A host value a signature's indicator states, with the process the indicator names.

    What tells whose process a value is of where no other record holds it
    (``reporting.indicator_records``): the process did something with the value,
    and nothing here says that it wrote it. ``kind`` is read from the value's
    form: a path, a registry path (``registry_value`` where data stood beside
    it, ``registry`` where nothing tells a key from a value), a mutex or a
    digest. ``process_id`` is the id the report's process list gives the
    process, ``guest_pid`` the guest's where the report states one, ``task``
    the task both are of. ``file_acts`` is what the sandbox's words beside a
    path say was done with the file (``reporting.file_acts``), empty where they
    say no such act; ``sample_process_tree`` is then whether they place the
    process in the sample's tree. ``registry_acts`` is what they say of a registry
    path (``reporting.recorded_events``), read by the rule drafts alone and in no
    dump.
    """

    model_config = _STRICT_CONFIG

    kind: Literal["path", "registry", "registry_value", "mutex", "hash"]
    value: str
    process_id: str
    guest_pid: str = Field(default="", exclude_if=lambda value: not value)
    task: str = Field(default="", exclude_if=lambda value: not value)
    file_acts: list[Literal["created", "written", "changed", "renamed", "opened"]] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    registry_acts: list[Literal["set", "created", "deleted", "opened", "read"]] = Field(
        default_factory=list, exclude=True
    )
    sample_process_tree: bool | None = Field(default=None, exclude_if=lambda value: value is None)
    # Whether it was read from a detonation's whole report and no answer of the
    # run lists it.
    unlisted: bool = Field(default=False, exclude_if=lambda value: not value)
    # The detonations the indicator was observed in (``ObservedIn``).
    observed_in: list[ObservedIn] = _observed_in()


class DynamicBehavior(BaseModel):
    """Aggregated sandbox behaviour: processes, registry, files, API stats, sigs."""

    model_config = _STRICT_CONFIG

    process_tree: list[ProcessNode] = Field(default_factory=list)
    # Each further detonation's listed processes, nested as ``process_tree``
    # is, by the detonation's name (``d2``…): the tree a record observed in
    # that detonation is placed against, never the job's own. Every further
    # detonation the run read has one, an empty list where its process view
    # lists no process. Empty, and left out of the dump, for a run with one
    # detonation.
    detonation_trees: dict[str, list[ProcessNode]] = Field(
        default_factory=dict, exclude_if=lambda value: not value
    )
    registry_mods: list[RegistryMod] = Field(default_factory=list)
    file_operations: list[dict[str, Any]] = Field(default_factory=list)
    # The paths a sandbox's own lists of written files hold, in the answers the
    # run read; they state neither a process nor an act. Left out of the dump
    # where the run read no such list.
    listed_writes: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    notable_apis: list[dict[str, Any]] = Field(default_factory=list)
    # The behaviour categories of the APIs the sandbox recorded the sample
    # calling, counted per category by what an API catalogue answer of the run
    # said of each name (one count per name). A name no catalogue answer
    # covers is not counted. Empty on a report stored before it was read.
    api_capabilities: dict[str, int] = Field(default_factory=dict)
    sandbox_signatures: list[SandboxSignature] = Field(default_factory=list)
    # The host values the signatures' indicators state, each with the process it
    # names. Empty, and left out of the dump, where they state none and on a
    # report stored before they were read.
    indicator_records: list[IndicatorRecord] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # How many indicators no answer lists and ``indicator_records`` does not
    # hold: those the signatures' answers count of a detonation whose whole
    # report was not read, and those past the records a report keeps
    # (``indicator_records.UNLISTED_RECORDS_KEPT``). Zero, and left out of the
    # dump, for none.
    indicators_unread: int = Field(default=0, exclude_if=lambda value: not value)
    # Sections this sandbox structurally cannot produce, by the platform's
    # section ids (``schemas.sandbox_report.SECTION_IDS``), printed as stored:
    # a report stored before the ids were normalised holds its sandbox's own
    # words, read through ``LEGACY_SECTION_IDS`` wherever compared. Named rather
    # than left empty: an empty API-call table reads as "the sample did
    # nothing", which is the opposite of "we could not see". Every renderer
    # prints "Not provided by this sandbox" for these, and no detection layer
    # treats them as negative evidence.
    unavailable: list[str] = Field(default_factory=list)
    # The parts the job's own detonation was seen to give whole, empty or not,
    # under the names ``unavailable`` uses: "none observed" is said of these alone.
    # ``None``, and left out of the dump, on a report stored before it was kept.
    given: list[str] | None = Field(default=None, exclude_if=lambda value: value is None)
    # Whether the run's sandbox answers list something that may have arranged persistence and
    # that no row says did: "no persistence observed" is then not said
    # (``ledger_projection.persistence_left_open``). ``False``, and left out of the dump, where
    # they list none and on a report stored before it was kept.
    persistence_open: bool = Field(default=False, exclude_if=lambda value: not value)


# ---------------------------------------------------------------------------
# Network IOCs
# ---------------------------------------------------------------------------


class MakerSource(BaseModel):
    """One kind of record a name's maker tally counted, with the processes it names.

    ``source`` is ``requests`` (the name's HTTP requests), ``lookups`` (its DNS
    requests that name their own process) or ``flows`` (the flows to
    ``addresses``, addresses it resolved to whose flows name the same
    processes). The processes as in :class:`TrafficMakers`, each kind left out
    of a dump where empty; ``more``: the records name more processes than are
    listed here (a request carrying part of its flow id's processes, or more
    processes of a kind reached an address than a name takes from it).
    """

    model_config = _STRICT_CONFIG

    source: Literal["requests", "lookups", "flows"]
    addresses: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    outside: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    launcher: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    unlisted: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    disputed: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    more: bool = Field(default=False, exclude_if=lambda value: not value)


class TrafficMakers(BaseModel):
    """The processes of another lineage than the sample's that a sandbox names for some traffic.

    Each as ``<image> (<field> N)``, ``<image> or <image> (<field> N)`` where its
    records give several programs, or ``<field> N`` where the report gives no
    image: ``outside``, listed processes outside the sample's process tree;
    ``launcher``, the generated launcher's processes; ``unlisted``, processes
    the report does not list among the task's processes; ``disputed``,
    processes the two lineage facts disagree about. ``more``: a name's
    addresses were reached by more processes of a kind than the name lists
    (``ledger_projection._ADDRESS_MAKERS_NAMED``); each address's row names
    its own. Left out of a dump where it is not set.
    """

    model_config = _STRICT_CONFIG

    outside: list[str] = Field(default_factory=list)
    launcher: list[str] = Field(default_factory=list)
    unlisted: list[str] = Field(default_factory=list)
    disputed: list[str] = Field(default_factory=list)
    more: bool = Field(default=False, exclude_if=lambda value: not value)
    # For a name: each kind of record the tally counted, with the processes
    # that kind of record names (``MakerSource``), so a sentence names every
    # source with its own makers. Left out of a dump where none is kept, so a
    # stored report reads as it was written.
    sources: list[MakerSource] = Field(default_factory=list, exclude_if=lambda value: not value)


class UnplacedTraffic(BaseModel):
    """The processes a part of a network view names for some traffic, which the rule did not place.

    A part of a view (a page, or an answer cut short) can only show that a
    record is the sample's: the sample's may stand in the part not read, so a
    record of it naming a process of another lineage places that process
    neither in the sample's tree nor outside it. Set where every record of the
    value names a process, none is the sample's, and some stand only in such
    parts. ``processes`` each process those records name, as
    :class:`TrafficMakers` names one; ``views`` the detonation of each view
    read as a part they stood in (``""`` where the run read no further
    detonation's view); ``placed`` the processes the value's other records name,
    placed under a kind of another lineage, ``None`` where there are none;
    ``more``: the records name more processes than are listed here.
    """

    model_config = _STRICT_CONFIG

    processes: list[str] = Field(default_factory=list)
    views: list[str] = Field(default_factory=list)
    placed: TrafficMakers | None = Field(default=None, exclude_if=lambda value: value is None)
    more: bool = Field(default=False, exclude_if=lambda value: not value)


class NetworkDomain(BaseModel):
    """Observed FQDN (DNS query / HTTP host / SNI)."""

    model_config = _STRICT_CONFIG

    fqdn: str
    queried_pids: list[int] = Field(default_factory=list)
    resolved_ips: list[str] = Field(default_factory=list)
    is_suspicious: bool = False
    reason: str | None = None
    # DGA likelihood in [0,1] (Shannon entropy + bigram rarity + supporting
    # signals); None when the label was too short to score.
    dga_score: float | None = None
    # IDN/punycode homograph signals.
    is_punycode: bool = False
    homograph_target: str | None = None
    # Where the name came from. ``sandbox`` is a resolution or a request the
    # sample actually made, ``strings`` a run of bytes in the file that has the
    # shape of a hostname — which is a far weaker claim and was being published
    # as though it were the same one — and ``analyst`` a name only an agent's
    # own artefact lists, which no tool saw and which is published only when
    # the judge names it. ``None`` for a producer that does not record it.
    source: Literal["sandbox", "analyst", "strings"] | None = None
    # Filled asynchronously by the threat-intel enrichment worker.
    reputation: dict[str, Any] | None = None
    # The reputation sources the enrichment asked that did not answer: what
    # they hold on the value is not known, whatever ``reputation`` says.
    # A tuple, so that the rows nobody asked about share the one empty default.
    reputation_not_answered: tuple[str, ...] = Field(default=(), exclude_if=lambda value: not value)
    # The sources that answered that they hold no record of the value.
    reputation_no_record: tuple[str, ...] = Field(default=(), exclude_if=lambda value: not value)
    # Which analysts listed this value as an indicator (an artifact of
    # endpoints, network values or IOCs), in the words the publish rule
    # reports. Stated in the reason a row is not published; a listing
    # publishes nothing — a sandbox row the rule would not publish on the
    # observation alone waits for the judge (``stix_renderer.sandbox_row_kwargs``).
    kept_by: list[str] = Field(default_factory=list)
    # Which analysts' claims mention the value without keeping it. Stated in
    # the reason a row is not published; it publishes nothing.
    mentioned_by: list[str] = Field(default_factory=list)
    # Whether only the capture's TLS names recorded this name, with no DNS or
    # HTTP view naming it: a TLS name says nothing about which process made
    # the connection, so the row waits for the judge.
    capture_only: bool = False
    # Whether the platform stopped reading the answers of this name's DNS
    # request before it had read them all: the request's questions shared more
    # answers than the request's own size bounds (``schemas.sandbox_document.
    # DnsAnswers``), so ``resolved_ips`` holds fewer addresses, never a wrong
    # one, and how many of the request's answers were not read for it. Left out
    # of a dump where nothing was withheld, so a stored report reads as before.
    resolved_ips_partial: bool = False
    resolved_ips_withheld: int = 0
    # Whose traffic it is where the sandbox's records name the process that
    # made it (``ledger_projection.traffic_maker``), read from the name's HTTP
    # requests, the DNS requests that name their own process and the flows to
    # the addresses it resolved to: ``True`` when one of them came from the
    # sample's process tree; and, where every one names a process of another
    # lineage, those processes by what they are (``TrafficMakers``). Left out
    # of a dump where none names a process, so a stored report reads as it
    # was written.
    sample_process_tree: bool | None = Field(default=None, exclude_if=lambda value: value is None)
    made_by: TrafficMakers | None = Field(default=None, exclude_if=lambda value: value is None)
    # Where a part of a view names processes for its traffic that the rule did
    # not place, and no record is the sample's or names no process
    # (``UnplacedTraffic``): the name is unattributed. Left out of a dump where
    # unset, so a stored report reads as it was written.
    unplaced: UnplacedTraffic | None = Field(default=None, exclude_if=lambda value: value is None)
    # The detonations the name was observed in (``ObservedIn``).
    observed_in: list[ObservedIn] = _observed_in()

    @model_serializer(mode="wrap")
    def _dump(self, handler: SerializerFunctionWrapHandler) -> Any:
        dumped = handler(self)
        if isinstance(dumped, dict) and not dumped.get("resolved_ips_partial"):
            dumped.pop("resolved_ips_partial", None)
            dumped.pop("resolved_ips_withheld", None)
        return dumped


class FlowProcess(BaseModel):
    """One process the flow rows to an address name, as the publish rule read those rows.

    ``ids`` are the numbers the rows give it, each under the field the row
    holds it under (``[field, number]``), in the readers' declared order;
    ``image`` its name where the rows give one as text, each program's where they
    give several (``a or b``); ``task`` the task the
    rows state (``PROCESS_TASK_KEY``). ``detonation`` names the detonation
    only where the platform's own reading of the view gives it (``d1`` for the
    job's own, ``d2``… for a further one), else ``""``. ``kind`` is the
    ``TrafficMakers`` kind the rule placed it under, ``""`` where it placed it
    under none; ``flows`` how many flow rows name it within one view (the most
    any one view holds, never a sum over views). ``counted`` is ``False``
    where its rows were read in more than one part view of its detonation and
    in no whole one, so ``flows`` is no count of its flows; left out of a dump
    where it is ``True``.
    """

    model_config = _STRICT_CONFIG

    ids: list[tuple[str, str]] = Field(default_factory=list)
    image: str = ""
    task: str = ""
    detonation: str = ""
    kind: str = ""
    flows: int = 1
    counted: bool = Field(default=True, exclude_if=lambda value: value)


class FlowPartView(BaseModel):
    """A network view the publish rule read as a part (``FlowReading.part_views``).

    ``detonation`` as in :class:`FlowProcess`; ``cut`` is ``True`` where the
    entry kept a prefix of its text (``entry_reading.CUT_AS_TEXT``) and the rule
    read every row the answer holds as a part's, ``False`` where the view itself
    is a page or a shortened answer.
    """

    model_config = _STRICT_CONFIG

    detonation: str = ""
    cut: bool = False


class FlowReading(BaseModel):
    """What the publish rule read in the flow rows to one address (``NetworkIP.flow_reading``).

    ``processes`` each process the rows name by a number or that the rule
    placed under a kind, once each (one flow read again in another view or a
    page is one process); ``unnamed`` how many rows name no process id and are
    placed under no kind, counted within one view of each detonation, and
    ``unnamed_counted`` ``False`` where such rows of one detonation were read
    in more than one part view and in no whole one, so ``unnamed`` is no count
    of their flows (left out of a dump where it is ``True``); ``part_views``
    the views of the run the rule read as a part. No process and no unnamed
    row: no flow row to the address was read. On such a reading,
    ``views_read`` is how many detonations' network views the rule read,
    whole or as a part (``0``: it read none), and ``capture_conversation``
    whether a conversation of the job's capture the network block read is
    with the address; both are left out of a dump where unset, so a reading
    recorded before them reads as it was written, and no decision reads
    either.
    """

    model_config = _STRICT_CONFIG

    processes: list[FlowProcess] = Field(default_factory=list)
    unnamed: int = 0
    unnamed_counted: bool = Field(default=True, exclude_if=lambda value: value)
    part_views: list[FlowPartView] = Field(default_factory=list)
    views_read: int | None = Field(default=None, exclude_if=lambda value: value is None)
    capture_conversation: bool = Field(default=False, exclude_if=lambda value: not value)


class NetworkIP(BaseModel):
    """Observed IPv4 / IPv6 endpoint."""

    model_config = _STRICT_CONFIG

    address: str
    port: int | None = None
    transport: Literal["tcp", "udp", "icmp", "other"] | None = None
    asn: str | None = None
    geo: str | None = None
    is_suspicious: bool = False
    # Where the address came from, with the same three answers and the same
    # weight a domain's and a URL's carry. The string sweep turns any run of
    # digits with dots in it into an address — one live bundle published
    # ``6.0.0.0``, a version number out of the strings table — and until this
    # the addresses were the one network kind nothing asked about.
    # ``None`` for a producer that does not record it.
    source: Literal["sandbox", "analyst", "strings"] | None = None
    reputation: dict[str, Any] | None = None
    # As a domain's: the sources asked that did not answer, and those that
    # hold no record.
    reputation_not_answered: tuple[str, ...] = Field(default=(), exclude_if=lambda value: not value)
    reputation_no_record: tuple[str, ...] = Field(default=(), exclude_if=lambda value: not value)
    # Whether a registry answered the ASN question and named none, or referred
    # to a registry that is not asked (``asn`` is then absent for good, and not
    # asked for again).
    asn_asked: bool = Field(default=False, exclude_if=lambda value: not value)
    # Whether the sandbox saw the sample's own process tree reach this address:
    # ``True`` when a flow to it came from the sample or a process it started,
    # ``False`` when every flow the report attributes came from another
    # process, ``None`` when the report does not say. A platform fact read
    # from the sandbox report's own process records, right or absent.
    sample_process_tree: bool | None = None
    # The processes outside the sample's tree that the report says made flows
    # to it, as ``<image> (<field> N)``: what the publish rule names when it
    # refuses the row. Empty when the report names none.
    outside_processes: list[str] = Field(default_factory=list)
    # On a row stored while the sandbox's own flag was read as a lineage: the
    # processes that made flows to it and that the flag alone, or the
    # submitted file's own process tree alone, named as the sample's, as
    # ``<image> (<field> N)``. The publish rule says why such a row states no
    # attribution; a row built now fills neither list.
    marked_only_processes: list[str] = Field(default_factory=list)
    file_only_processes: list[str] = Field(default_factory=list)
    # The name the sandbox whose mark ``marked_only_processes`` are declares
    # (its report format's display name). ``None`` on a row stored before it
    # was recorded, and then left out of the dump; the publish rule then
    # names the one sandbox whose mark such a row could be.
    marked_by: str | None = Field(default=None, exclude_if=lambda value: value is None)
    # The processes the report names for its flows that it does not list
    # among the task's processes, where every flow to it names such a one
    # (``TrafficMakers.unlisted``); left out of a dump where none is.
    unlisted_processes: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    # The script hosts naming a generated launcher whose attribution the report
    # does not establish (no such host is an ancestor of the sample's process)
    # that made flows to it, as ``<image> (<field> N)``, where every flow to it
    # names such a host; left out of a dump where none is.
    launcher_unsettled_processes: list[str] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # What the publish rule read in the flow rows to it (``FlowReading``): set
    # (possibly empty) by the projection that built the row, ``None`` on a row
    # read from a report stored before it was recorded, and then left out of
    # the dump. The words of the rule's sentence come from it; no decision
    # reads it.
    flow_reading: FlowReading | None = Field(default=None, exclude_if=lambda value: value is None)
    # Whether the address is a public DNS resolver's, which a sandbox guest
    # reaches whatever the sample does.
    public_resolver: bool = False
    # Who listed the value, and who only mentioned it; see ``NetworkDomain``.
    kept_by: list[str] = Field(default_factory=list)
    mentioned_by: list[str] = Field(default_factory=list)
    # The detonations the address was observed in (``ObservedIn``).
    observed_in: list[ObservedIn] = _observed_in()


class NetworkURL(BaseModel):
    """Observed HTTP request URL."""

    model_config = _STRICT_CONFIG

    url: str
    # The HTTP method the evidence records for the request, ``None`` when no
    # record holds one: a URL read out of the file's bytes was made by no
    # request anybody saw, and a default "GET" contradicted a POST beacon.
    method: str | None = None
    status: int | None = None
    user_agent: str | None = None
    # Where the URL came from, with the same three answers and the same weight
    # a domain's ``source`` carries. A run of bytes in the file that has the
    # shape of a URL is a far weaker claim than a request the sample made, and
    # the two were being published as though they were the same one.
    # ``None`` for a producer that does not record it.
    source: Literal["sandbox", "analyst", "strings"] | None = None
    # Whose traffic it is where the sandbox's records name the process that
    # made it (``ledger_projection.traffic_maker``): ``True`` when a record of
    # it came from the sample's process tree; and, where every record that
    # names a process names one of another lineage, those processes by what
    # they are (``TrafficMakers``). Left out of a dump where the records name
    # none, so a stored report reads as it was written.
    sample_process_tree: bool | None = Field(default=None, exclude_if=lambda value: value is None)
    made_by: TrafficMakers | None = Field(default=None, exclude_if=lambda value: value is None)
    # As a name's (``NetworkDomain.unplaced``): the request is unattributed.
    unplaced: UnplacedTraffic | None = Field(default=None, exclude_if=lambda value: value is None)
    # The detonations the request was observed in (``ObservedIn``).
    observed_in: list[ObservedIn] = _observed_in()
    # Of a request the sandbox recorded: the entries that list it with this method and
    # user agent.
    evidence_ids: list[str] = _row_entries()


class NamedBeside(BaseModel):
    """The processes a value's records name where they leave open whose its traffic is.

    Said beside the open state, and read by no decision. ``more`` is that they name further
    processes, left out here.
    """

    model_config = _STRICT_CONFIG

    processes: list[str] = Field(default_factory=list)
    more: bool = Field(default=False, exclude_if=lambda value: not value)


class NetworkIOCs(BaseModel):
    """Container for every typed network indicator from the sandbox."""

    model_config = _STRICT_CONFIG

    domains: list[NetworkDomain] = Field(default_factory=list)
    ips: list[NetworkIP] = Field(default_factory=list)
    urls: list[NetworkURL] = Field(default_factory=list)
    user_agents: list[str] = Field(default_factory=list)
    ja3_fingerprints: list[str] = Field(default_factory=list)
    ja3s_fingerprints: list[str] = Field(default_factory=list)
    # The processes named beside an open state, by the url or name of its row. Left out of
    # a dump where the records of none name one.
    named_beside: dict[str, NamedBeside] = Field(
        default_factory=dict, exclude_if=lambda value: not value
    )

    @model_validator(mode="after")
    def _an_address_is_an_address(self) -> NetworkIOCs:
        """A stored domain row whose name is an address, read as that address's row.

        The address's own row stands where the block holds one; otherwise the
        name's becomes it, with what the row states of the traffic.
        """
        from malspark.extractors.network_extractor import address_as_a_host, is_public_resolver

        named = [(row, address_as_a_host(row.fqdn)) for row in self.domains]
        if not any(address for _row, address in named):
            return self
        held = {address_as_a_host(row.address) for row in self.ips}
        for row, address in named:
            if not address or address in held:
                continue
            held.add(address)
            outside = list(row.made_by.outside) if row.made_by else []
            unlisted = list(row.made_by.unlisted) if row.made_by else []
            self.ips.append(
                NetworkIP(
                    address=address,
                    source=row.source,
                    reputation=row.reputation,
                    # ``False`` says a process outside the tree made every flow:
                    # stated only where the row names one.
                    sample_process_tree=(
                        True if row.sample_process_tree else False if outside else None
                    ),
                    outside_processes=outside,
                    unlisted_processes=unlisted if not outside else [],
                    public_resolver=is_public_resolver(address),
                    kept_by=list(row.kept_by),
                    mentioned_by=list(row.mentioned_by),
                    observed_in=list(row.observed_in),
                )
            )
        self.domains = [row for row, address in named if not address]
        return self


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------


class EnrichmentNotAsked(BaseModel):
    """A network value the post-verdict enrichment left unasked, and the questions it did not ask.

    The enrichment asks at most the operator's per-kind lookup cap
    (``enrichment_max_lookups``, ``cap`` here) of the values still to ask about;
    every value past it is listed, with each question it would have been asked
    (``reputation``, ``asn``, ``geo``), so a missing reputation is read as
    "not asked" and never as "clean".
    """

    model_config = _STRICT_CONFIG

    kind: Literal["domain", "ip"]
    value: str
    questions: list[str] = Field(default_factory=list)
    cap: int


class PersistenceMechanism(BaseModel):
    """One detected persistence mechanism, mapped to MITRE where possible."""

    model_config = _STRICT_CONFIG

    # One vocabulary per platform the router accepts. A Windows-only list made
    # every macOS launch agent and every Android boot receiver arrive as
    # "other", which is the same as not reporting the mechanism at all: the
    # kind is what a reader scans for and what the technique id is checked
    # against.
    kind: Literal[
        # ── Windows (PE) ─────────────────────────────────────
        "registry_run",
        "scheduled_task",
        "service",
        "wmi_subscription",
        "com_hijacking",
        "startup_folder",
        "dll_search_hijacking",
        "driver",
        "image_hijack",
        "appinit_dll",
        "lsa_provider",
        "winlogon_helper",
        # ── Linux (ELF) ──────────────────────────────────────
        "systemd_service",
        "systemd_timer",
        "cron_job",
        "init_d",
        "rc_local",
        "ld_preload",
        "xdg_autostart",
        "shell_profile",
        "udev_rule",
        "kernel_module",
        # ── macOS (Mach-O) ───────────────────────────────────
        "launch_agent",
        "launch_daemon",
        "login_item",
        "kernel_extension",
        "configuration_profile",
        # ── Android (APK/DEX) ────────────────────────────────
        "boot_receiver",
        "device_admin",
        "accessibility_service",
        "foreground_service",
        "work_scheduler",
        # ── Fallback ─────────────────────────────────────────
        "other",
    ]
    target: str  # registry path / file path / service name
    payload: str = ""  # command line / dll path / binary
    technique_id: str | None = None
    evidence_ref: str = ""
    # The registry value the mechanism was written as under ``target``, and the
    # pids of the calls that wrote it, where the record names them: what
    # attributes the mechanism to the sample's process tree. Left out of the
    # dump where the record names none, as on a report stored before them.
    value_name: str | None = Field(default=None, exclude_if=lambda value: value is None)
    pids: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)


# ---------------------------------------------------------------------------
# MITRE ATT&CK mapping
# ---------------------------------------------------------------------------


def confidence_text(value: float | None) -> str:
    """A technique's confidence as a report prints it: "not given" when none was."""
    return "not given" if value is None else f"{value:.2f}"


class CapabilityCell(BaseModel):
    """One cell in the tactic×technique heatmap."""

    model_config = _STRICT_CONFIG

    tactic: str  # ATT&CK tactic ID, e.g. "TA0002"
    tactic_name: str
    technique_id: str  # e.g. "T1055"
    technique_name: str
    evidence: list[str] = Field(default_factory=list)
    # The highest number a source put on the technique, or ``None`` when no
    # source gave one — printed "not given", never as a confidence of zero.
    confidence: Annotated[float, Field(ge=0.0, le=1.0)] | None = None
    # Who stated ``confidence``: "the judge", "the static analyst". Empty when
    # no source gave a number and on a row stored before it was recorded.
    confidence_source: str = ""
    contributing_layers: list[str] = Field(default_factory=list)
    # ``False`` when the ATT&CK catalogue has no entry for this id and the
    # producer kept it after being told. The row stays — deleting an analyst's
    # answer is what this pipeline stopped doing — and every renderer prints
    # the marker beside it. Defaults ``True`` so rows persisted before the flag
    # existed keep their meaning.
    technique_id_valid: bool = True
    # The catalogue's own scope for the technique: the ATT&CK domain that owns
    # it and the platforms it declares. Filled from the catalogue by the
    # matrix builder; empty when the catalogue had nothing to say. The FP
    # linter's platform check reads them.
    platforms: list[str] = Field(default_factory=list)
    domain: str = ""
    # Why this technique is not in ``ttp_mappings``, in words, and empty when
    # it is. Two rules put a sentence here: an id the ATT&CK catalogue has no
    # entry for, and one whose domain or platforms the sample cannot host
    # after the producer was told and kept it. The row itself stays exactly as
    # the producer wrote it — this says what the report did with it.
    not_published: str = ""
    # A note on a published row, in words, and empty when there is none: the
    # analyst claims naming it read as absence and the analyst kept the
    # technique when asked (``isr_models.ABSENCE_TECHNIQUE_MARKER``). It
    # changes nothing about the row's publication.
    note: str = ""
    # Each analyst statement naming the technique, verbatim, labelled by the
    # analyst's layer ("static: …"): printed where a technique's rules matched
    # no import, so a reader weighs what the analysts said.
    statements: list[str] = Field(default_factory=list)
    # The analyst layers that named the technique in a statement of their own:
    # each distinct statement, compared by its normalised text, credited to the
    # first layer that wrote it (``capability_matrix.independent_statements``).
    # A layer that only repeated another's words, or named the technique only on
    # a finding's title, is not in it. Corroboration is two of these.
    independent_layers: list[str] = Field(default_factory=list)
    # How many analyst statements naming the technique repeated one written
    # before them, word for word once normalised, and were counted once.
    identical_statements: int = 0
    # The distinct places in the sample the analyst statements naming the
    # technique cite (``analysis.evidence_roots``): two layers reading one
    # string at one place are one root. A fact beside the layers; nothing
    # decides on it. Empty on rows built without the ledger.
    evidence_roots: list[str] = Field(default_factory=list)
    # One ``<entry id>: no: <reason>`` per cited entry that gave no root, the ones
    # cited for an absence among them.
    roots_not_read: list[str] = Field(default_factory=list)
    # The ledger entries and sandbox items behind the technique: each cited
    # source that gives a statement naming it a root, and each asserting
    # entry whose rows name it (``validation.technique_sources``). One entry
    # is one source however many agents cite it. Empty on rows built without
    # the ledger.
    sources: list[str] = Field(default_factory=list)
    # The sources every statement naming it cites to state an absence
    # (``validation.technique_absence_sources``), kept among ``sources`` and
    # printed apart from its evidence (``reporting.technique_evidence``).
    absence_sources: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    # The technique's evidence, the one set every surface that shows the
    # technique prints (``reporting.technique_evidence``): the entries cited by
    # the statements that name it (its claims and findings, a map the judge
    # made, an asserting tool's own entry) that the run issued, in ledger
    # order, an entry that only looked the catalogue up left out; without a
    # ledger, the ids its statements cite. ``[]`` is a technique whose
    # statements cite no entry; ``None`` is a row stored before the set was
    # recorded, and is left out of the stored row.
    evidence_ids: list[str] | None = Field(default=None, exclude_if=lambda value: value is None)
    # How many of ``sources`` are independent: sources whose roots overlap
    # (two tools reading one place) count once.
    independent_sources: int = 0
    # The matrix's own decision, the one ``TTPMapping.is_corroborated`` carries
    # for a published row, so the console reads it rather than recounting.
    # ``None`` on a cell stored before it was recorded.
    is_corroborated: bool | None = None
    # The sources counted by what each is: ``code``, ``run``, ``rule``,
    # ``artefact`` (a place in the file), ``report`` (an external assessment of
    # the whole file) or ``unplaced`` (cited, giving no root).
    source_kinds: dict[str, int] = Field(default_factory=dict)
    # ``capability`` when no source is behaviour (code, run, rule) and the
    # placed ones are all artefacts of the file: what the sample can do, not
    # what it was seen doing; ``unobserved`` when no source is behaviour and
    # one is an external assessment or none is placed. Empty otherwise.
    support: str = ""
    # The ``sources`` placed nowhere (``unplaced``), and the entries among them whose rows of
    # the processes the sample started hold a value a statement names
    # (``validation.shown_not_counted``): no word on whether the act was observed.
    unplaced_sources: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    shown_in: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    # The row the judge kept or mapped the technique on, as the judge copied it: never the
    # entry's own text. The entry is in ``note``, or in ``not_published`` where the row does
    # not stand. Left out of the stored row when empty.
    judge_row: str = Field(default="", exclude_if=lambda value: not value)


class TTPMapping(BaseModel):
    """Detailed technique→evidence record, richer than ``CapabilityCell``."""

    model_config = _STRICT_CONFIG

    technique_id: str
    technique_name: str
    tactic: str = ""
    tactic_name: str = ""
    evidence_quotes: list[str] = Field(default_factory=list)
    # See ``CapabilityCell.confidence``: ``None`` when no source gave a number.
    confidence: Annotated[float, Field(ge=0.0, le=1.0)] | None = None
    contributing_layers: list[str] = Field(default_factory=list)
    is_corroborated: bool = False
    # See ``CapabilityCell.technique_id_valid``.
    technique_id_valid: bool = True
    # See ``CapabilityCell.independent_layers`` and ``identical_statements``.
    independent_layers: list[str] = Field(default_factory=list)
    identical_statements: int = 0
    # See ``CapabilityCell.evidence_roots`` and ``roots_not_read``.
    evidence_roots: list[str] = Field(default_factory=list)
    roots_not_read: list[str] = Field(default_factory=list)
    # See ``CapabilityCell.sources``, ``absence_sources``, ``independent_sources``,
    # ``source_kinds`` and ``support``.
    sources: list[str] = Field(default_factory=list)
    absence_sources: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    # See ``CapabilityCell.evidence_ids``.
    evidence_ids: list[str] | None = Field(default=None, exclude_if=lambda value: value is None)
    independent_sources: int = 0
    source_kinds: dict[str, int] = Field(default_factory=dict)
    support: str = ""
    # See ``CapabilityCell.unplaced_sources`` and ``shown_in``.
    unplaced_sources: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    shown_in: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    # The entries of ``evidence_ids`` that record an act of the sample's own processes its
    # statement names (``corroboration.SampleActs``), read where a rule asserted it and no
    # analyst claimed it: such a row is not a rule match alone. Left out when empty.
    observed_entries: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    # The layers in ``contributing_layers`` that named it only in claims a
    # tool-less retry added and nothing of their own backs
    # (``validation.retry_claim_unbacked``): listed, never counted as a layer
    # that names it. Left out of the stored row when empty.
    retry_only_layers: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    # The detonations whose sandbox signatures tag the technique, where a
    # further detonation's do (``ObservedIn``), each with those signatures.
    observed_in: list[ObservedIn] = _observed_in()


class AttckLink(BaseModel):
    """One ATT&CK object a published technique links to, as the cached bundle states it."""

    model_config = _STRICT_CONFIG

    attck_id: str = ""
    name: str = ""
    # The relationship's own sentence on how it applies to the technique
    # (mitigations); empty for a detection strategy or a data component.
    text: str = ""


class AttckDefenseRow(BaseModel):
    """What ATT&CK itself lists against one published technique.

    Read from the cached ATT&CK bundles with no model call
    (``memory.attck_defense``); ``evidence_ids`` are the technique's evidence
    (``reporting.technique_evidence``), so the row cites what the technique
    rests on, ``sandbox_items`` the sandbox items among its sources, and
    ``absence_sources`` the sources its statements cite only to state an
    absence, printed apart.
    """

    model_config = _STRICT_CONFIG

    technique_id: str
    technique_name: str = ""
    mitigations: list[AttckLink] = Field(default_factory=list)
    detection_strategies: list[AttckLink] = Field(default_factory=list)
    data_components: list[AttckLink] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    sandbox_items: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    absence_sources: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)


# ---------------------------------------------------------------------------
# Attribution
# ---------------------------------------------------------------------------


# What a family field holds when it names no family: a placeholder a model or
# a sandbox wrote for "none", compared case-folded.
NO_FAMILY_WORDS = frozenset({"", "unknown", "none", "n/a"})


def stated_family(family: Any) -> str:
    """The family a run states, as written and on one line, or ``""`` for a placeholder.

    The one reader the report and the export share, so neither names a family
    "Unknown" that the other says is none.
    """
    written = " ".join(str(family or "").split())
    return "" if written.casefold() in NO_FAMILY_WORDS else written


class FamilyAttribution(BaseModel):
    """Best-guess malware family / actor / campaign attribution."""

    # Permissive on purpose: every report written before the in-process
    # case-prior retrieval went carries ``attck_case_candidates`` (usually
    # ``[]``). The key is ignored on load rather than kept as a field nothing
    # writes.
    model_config = _PERMISSIVE_CONFIG

    family: str | None = None
    # The judge's number for the family, or ``None`` when nobody stated one.
    family_confidence: Annotated[float, Field(ge=0.0, le=1.0)] | None = None
    # D11 grounding flag — True when the family was named by at least one
    # supporting source (sandbox CTI ``family[]``, sandbox signature, or
    # an ISR claim). False means the value came from the LLM/heuristic
    # path with no evidence in the deterministic layers; the UI should
    # render it with a "low confidence" badge. Defaults to True so legacy
    # rows persisted before the guardrail (where every populated family
    # was implicitly grounded) keep their meaning.
    family_grounded: bool = True
    # The ledger entries the judge cited for the name, and who named it:
    # ``judge`` when the judge's assessment carried it, ``sandbox`` when the
    # judge abstained and the sandbox's own ``cti.family[]`` supplied it.
    # Empty and ``None`` on a report stored before either was recorded.
    family_evidence_ids: list[str] = Field(default_factory=list)
    family_source: Literal["judge", "sandbox"] | None = None
    # What the family's source judged, where it was not the sample alone: a
    # sandbox handed a generated launcher's archive named it from the archive
    # run from its picked script. ``None`` where nothing qualifies it, and then
    # left out of a dump, so a stored report reads as before.
    family_note: str | None = None
    actor: str | None = None
    campaign: str | None = None
    # Filled by ``attribution.py`` from the Qdrant LTM nearest neighbours.
    similar_samples: list[dict[str, Any]] = Field(default_factory=list)
    # Exact normalized-opcode-hash matches against previously analysed samples
    # (deterministic code-reuse links). Each row: family, confidence,
    # shared_functions, sample_ids, example_functions, match_method, source.
    # Populated by the report builder from the judge node's function-hash pass.
    function_hash_matches: list[dict[str, Any]] = Field(default_factory=list)
    # Offensive-tool / commodity-RAT byte markers found in the sample or in a
    # carved payload. Each row: family, tool, kind, confidence, markers.
    # Sibling of function_hash_matches, and the only family source that works
    # without a sandbox — cti.family[] is otherwise the sole producer.
    # Family-feature RAG candidates — families retrieved by static-feature
    # similarity to a reference fingerprint KB, surfaced as evidence the LLM
    # weighed (sibling of function_hash_matches). Each row: family, similarity,
    # malware_category, sample_count, match_method, source. Populated by the report
    # node from the judge node's RAG pass (empty unless the RAG is enabled and a
    # fingerprint catalog is present).
    family_rag_candidates: list[dict[str, Any]] = Field(default_factory=list)

    @model_serializer(mode="wrap")
    def _dump(self, handler: SerializerFunctionWrapHandler) -> Any:
        dumped = handler(self)
        if isinstance(dumped, dict) and dumped.get("family_note") is None:
            dumped.pop("family_note", None)
        return dumped


# ---------------------------------------------------------------------------
# Detection rules + defence
# ---------------------------------------------------------------------------


class SampleString(BaseModel):
    """One string of a drafted YARA rule, as the rule's engine found it in the sample.

    ``offset`` is the first byte the engine matched the string at, counted from
    the start of the file, and ``None`` when it matched nowhere in the sample.
    The first place only: the record stays the size of the rule however often
    the sample repeats a string, and the rule, run again, finds every place.
    """

    model_config = _STRICT_CONFIG

    identifier: str
    offset: int | None = None


# The clauses of a drafted YARA rule's condition, in the order the draft writes
# them: the sample's sha256 and the rule's strings. ``imphash``, the sample's
# import hash, is no clause a draft writes, since it also matches files that
# are not the sample; a stored record that names it is read as stored.
RuleClause = Literal["sha256", "imphash", "strings"]


class ValueLeftOut(BaseModel):
    """A value a built draft left out, and why (``detection_signatures``).

    Kept on the rule's record, never printed: ``why`` is the catalogue's reason
    or the selected value it is taken out for (``selection_specific``), or why
    a file name is not matched on (``file_acts``), which the draft counts.
    """

    model_config = _STRICT_CONFIG

    value: str
    why: str


class DetectionRule(BaseModel):
    """Auto-generated detection content with the body kept as plain text."""

    model_config = _STRICT_CONFIG

    kind: Literal["yara", "sigma", "suricata", "snort"]
    name: str
    body: str
    auto_generated: bool = True
    source_evidence: list[str] = Field(default_factory=list)
    compile_error: str | None = None  # only set when template validation fails
    # A drafted YARA rule checked against the sample it was drafted from
    # (``reporting.detection_signatures``): whether the rule matched it, which
    # clauses of its condition held (the engine's answer, in the draft's order;
    # empty when none did), each of the rule's strings with where the engine
    # first found it, or why the rule was not checked. Absent on a Sigma or
    # Suricata draft, which no engine runs on a file, and on a rule stored
    # before the check, which renders as it did.
    matches_sample: bool | None = Field(default=None, exclude_if=lambda value: value is None)
    matched_by: list[RuleClause] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    sample_strings: list[SampleString] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    sample_not_checked: str | None = Field(default=None, exclude_if=lambda value: value is None)
    # What the analyst report says of the draft beside its name, set where the
    # record is built (``detection_signatures.rule_standing``): whether it
    # prints the body, and the sentence it prints, the Precision line or why
    # the body is left out. Absent on a rule stored before the field existed.
    printed: bool | None = Field(default=None, exclude_if=lambda value: value is None)
    standing: str | None = Field(default=None, exclude_if=lambda value: value is None)
    # Whether the draft passed the check a body is printed by
    # (``detection_signatures.analyst_print_gate``): the default download serves
    # it, wherever its body is printed. Absent as the two above are.
    passed_check: bool | None = Field(default=None, exclude_if=lambda value: value is None)
    # Each value narrowing took out of a built Sigma draft, with why
    # (``detection_signatures.selection_specific``). Left out of the stored row
    # when empty.
    values_left_out: list[ValueLeftOut] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # What the report says of the values a behaviour or traffic draft matches on
    # that no event of a run was read of (``reporting.recorded_events``).
    # Left out of the stored row when an event of every one was.
    no_event_read: str = Field(default="", exclude_if=lambda value: not value)


class OwnFunction(BaseModel):
    """One function of the program's own code, as the run's function index states it.

    ``calls`` is ``None`` where the index lists nothing of what it calls;
    ``texts`` holds the first of its ``texts_total`` texts, each the sample's
    own, and the total is ``None`` where the index lists texts of it without
    their addresses or kept no row of it; ``listed_in`` the entries that hold its
    code, ``None`` where the report did not ask who read it, and ``in_part`` whether
    they hold a part of it only.
    """

    model_config = _STRICT_CONFIG

    address: str
    name: str = ""
    size: int = 0
    calls: int | None = None
    texts: list[str] = Field(default_factory=list)
    texts_total: int | None = 0
    listed_in: list[str] | None = Field(default=None, exclude_if=lambda value: value is None)
    in_part: bool = Field(default=False, exclude_if=lambda value: not value)


class OwnTextTable(BaseModel):
    """A table of texts the program's own functions refer to, and which of them do.

    ``entries_read`` says what ended the reading of its entries where the file does
    not state their number.
    """

    model_config = _STRICT_CONFIG

    address: str
    entries: int = 0
    entries_read: str = Field(default="", exclude_if=lambda value: not value)
    functions: list[str] = Field(default_factory=list)
    texts: list[str] = Field(default_factory=list)


class OwnFunctions(BaseModel):
    """The functions the file's own function table places in the program's own code.

    Read from the file, not observed (``reporting.program_functions``).
    ``total`` and ``tables_total`` count what ``entry`` states; ``listed`` how
    many of the functions an agent had listed to their end, ``None`` where not
    asked, and ``listed_in_part`` how many it asked for that no entry lists whole.
    """

    model_config = _STRICT_CONFIG

    entry: str = ""
    named_by: str = ""
    total: int = 0
    listed: int | None = Field(default=None, exclude_if=lambda value: value is None)
    listed_in_part: int = Field(default=0, exclude_if=lambda value: not value)
    rows: list[OwnFunction] = Field(default_factory=list)
    tables: list[OwnTextTable] = Field(default_factory=list)
    tables_total: int = 0


class DraftNotBuilt(BaseModel):
    """A rule format the run drafted nothing in, and why (``detection_signatures``).

    Said where the drafts are listed, so a missing format is never silent.
    ``why`` is a clause, completed by ``detection_signatures.not_drafted_sentence``.
    """

    model_config = _STRICT_CONFIG

    kind: Literal["yara", "sigma", "suricata", "snort"]
    why: str


class DefensiveRecommendation(BaseModel):
    """One actionable blue-team recommendation."""

    model_config = _STRICT_CONFIG

    category: Literal[
        "firewall",
        "edr_hunting",
        "registry_hardening",
        "gpo",
        "patching",
        "user_awareness",
        "other",
    ]
    action: str
    rationale: str
    priority: Literal["P0", "P1", "P2"]
    # Link each recommendation to the ATT&CK technique it
    # defends against, and carry concrete detection guidance (specific API /
    # registry key / telemetry source / sigma-yara pointer) rather than prose.
    technique_id: str | None = None
    detection: str | None = None


class ExternalReference(BaseModel):
    """Outbound link in the report references section."""

    model_config = _STRICT_CONFIG

    source: str  # "VirusTotal", "MalwareBazaar", "MITRE ATT&CK", ...
    url: str
    note: str | None = None
    # Whether the Sigma draft lists this link among its references, as the
    # lookup it came from declares (``reporting.reference_urls``' ``sigma``).
    # Left out of the dump when false, so a stored report dumps as it did.
    sigma: bool = Field(default=False, exclude_if=lambda value: not value)


# ---------------------------------------------------------------------------
# Professional-report front-matter & technical spine
# ---------------------------------------------------------------------------
#
# Additive, all-optional containers modelled on the reference spec at
# other/docs/report-reference/malware-analysis-report-reference.md. Deterministic
# extractors fill the front-matter / IOC / fingerprint fields; the
# section-wise Composer fills the prose subsections, each grounded in
# captured tool evidence. Every field defaults empty so a report never regresses
# when a section has no evidence — the renderer states absence explicitly.

TLPLevel = Literal["CLEAR", "GREEN", "AMBER", "AMBER_STRICT", "RED"]


class VersionHistoryEntry(BaseModel):
    """One row of the report's revision-history table (reference §2)."""

    model_config = _STRICT_CONFIG

    version: str
    date: str
    authors: str
    description: str


class ReportFrontMatter(BaseModel):
    """Cover / front-matter identity block (reference §1)."""

    model_config = _STRICT_CONFIG

    publisher: str = "Malspark"
    product_type: str = "Malware Analysis Report"
    malware_name: str | None = None  # headline name (family or sample-derived)
    codename: str | None = None
    subtitle: str | None = None  # one-line targeting descriptor
    version: str = "1.0"
    report_date: str | None = None
    report_number: str | None = None
    authors: str | None = None
    team: str | None = None
    tlp: TLPLevel = "CLEAR"
    copyright: str | None = None
    license: str | None = None


class CliFlag(BaseModel):
    """A single command-line flag/argument the sample accepts (reference §8.2)."""

    model_config = _STRICT_CONFIG

    flag: str
    description: str
    evidence_ref: str | None = None


class ServiceProcessKill(BaseModel):
    """Service/process termination behaviour (reference IV.1)."""

    model_config = _STRICT_CONFIG

    kill_list: list[str] = Field(default_factory=list)
    white_list: list[str] = Field(default_factory=list)
    mechanism: str | None = None  # e.g. "Toolhelp32 + ControlService", "net stop / taskkill"


class EncryptionScheme(BaseModel):
    """Reverse-engineered crypto scheme (reference I.6 / IV.1)."""

    model_config = _STRICT_CONFIG

    cipher: str | None = None  # e.g. "AES-256"
    mode: str | None = None  # e.g. "CBC", "GCM"
    library: str | None = None  # e.g. "OpenSSL EVP", "Windows CNG (BCrypt)"
    key_source: str | None = None
    key_management: str | None = None
    iv: str | None = None
    file_marker: str | None = None
    extension: str | None = None  # appended extension, e.g. ".MEDUSA"
    partial_threshold: str | None = None  # e.g. "files > 8 MB partially encrypted"
    per_file_key: bool | None = None
    evidence_ref: str | None = None


class RansomNote(BaseModel):
    """Extracted ransom-note artefact (reference IV.1)."""

    model_config = _STRICT_CONFIG

    filename: str | None = None
    verbatim_content: str | None = None
    sections: list[str] = Field(default_factory=list)
    company_id_hash: str | None = None
    # The entry and the sandbox item that hold the note whole: the platform
    # prints the text from the record. Asked for only where the sandbox extracted
    # a note (``composer._HeldNoteOut``), and left out of the dump elsewhere.
    evidence_ref: SkipJsonSchema[str | None] = Field(default=None, exclude_if=lambda v: not v)
    # Code's, never the model's: the entries whose answer holds every line of a text the
    # writer copied itself (``extracted_record.entries_of_the_text``). Absent from the
    # schema, and left out of the dump when empty.
    held_in: SkipJsonSchema[list[str]] = Field(default_factory=list, exclude_if=lambda v: not v)


class TechnicalSubsection(BaseModel):
    """A free-prose technical-spine subsection authored by the Composer.

    Used for the narrative subsections that don't warrant their own typed model
    (packing/obfuscation, string resolution, discovery, persistence detail,
    message/packet structure, evasion/anti-forensics). ``body`` is empty when no
    evidence supports the subsection; the renderer then states absence.
    """

    model_config = _STRICT_CONFIG

    title: str
    body: str = ""
    evidence_refs: list[str] = Field(default_factory=list)


def _without_text(sub: TechnicalSubsection | None) -> bool:
    return sub is None or not sub.body.strip()


class FlowStep(BaseModel):
    """One step of what the sample does from its entry point to steady state.

    ``voice`` is the report model's own mark: ``observed`` for a step a sandbox
    watched, ``assessed`` for one read from the code or inferred. The renderer
    prints the mark as written; the validation loop asks the model once when an
    ``observed`` step cites no sandbox entry and records it if the step stays.
    """

    model_config = _STRICT_CONFIG

    order: int
    action: str
    voice: Literal["observed", "assessed"] = "assessed"
    evidence_refs: list[str] = Field(default_factory=list)


class ConfigItem(BaseModel):
    """One configuration value the report model recovered, and how."""

    model_config = _STRICT_CONFIG

    key: str
    value: str
    how_obtained: Literal["decrypted", "observed", "static-string", "inferred"] = "inferred"
    evidence_refs: list[str] = Field(default_factory=list)


def _host_kind_enum(schema: dict[str, Any]) -> None:
    """The kind words the report model types an identifier with, as the schema's enum."""
    from malspark.reporting.stated_host_values import kind_words

    schema["enum"] = list(kind_words())


def _host_use_enum(schema: dict[str, Any]) -> None:
    """The use words, as the schema's enum."""
    from malspark.reporting.stated_host_values import use_words

    schema["enum"] = list(use_words())


class HostIdentifier(BaseModel):
    """One identifier the report model read that a responder can look for on a host.

    What it is in a responder's words, the value as the entry it was read in
    records it, what the sample uses it for where the evidence says, and the
    entries it was read in. Model-written and printed as written; the platform
    copies no string into it.
    """

    # The docstring is the schema's description the model is shown: what is
    # code's is said here. ``kind`` is one word of the closed vocabulary
    # (``data/host_identifier_kinds_v1.json``, the schema's enum) and ``use``
    # what the evidence shows the sample doing with the value; a kind outside
    # the vocabulary (a report stored before it) is read as written and never
    # exported (``reporting.stated_host_values``). ``held_in`` is code's, never
    # the model's: the cited entries that hold the value whole, written when
    # the composer applies the section (``stated_host_values.with_held_in``)
    # and absent from the schema; empty too for a registry key or value written
    # as a piece of a command that no record settles. ``None`` where no check is
    # recorded and an empty ``use`` are left out of the dump, so a stored report
    # reads and dumps as it did.
    model_config = _STRICT_CONFIG

    kind: str = Field(json_schema_extra=_host_kind_enum)
    value: str
    purpose: str = ""
    use: str = Field(default="", json_schema_extra=_host_use_enum, exclude_if=lambda v: not v)
    evidence_refs: list[str] = Field(default_factory=list)
    held_in: SkipJsonSchema[list[str] | None] = Field(
        default=None, exclude_if=lambda value: value is None
    )
    # Code's too, written by the same scan where ``held_in`` is empty: what the
    # cited entries hold of the value instead (``stated_host_values.HeldScan``),
    # which the refusal says (``nowhere`` where none holds its text at all).
    # ``None`` where one holds it whole and on a report stored before the scan
    # recorded it; left out of the dump then.
    unheld_as: SkipJsonSchema[str | None] = Field(
        default=None, exclude_if=lambda value: value is None
    )
    # Code's too, written by the same scan where ``held_in`` is empty and the
    # value's ends are all that is missing: the cited entries that hold it inside a
    # longer run of letters or digits, on which it is published with that said.
    # ``None`` anywhere else and on a report stored before the scan recorded it.
    held_inside: SkipJsonSchema[list[str] | None] = Field(
        default=None, exclude_if=lambda value: value is None
    )
    # Code's too: the registry key or value a row's value names where it is
    # written as a piece of a command (``<key> /v <name>``) and the record of
    # that write settles it (``stated_host_values.command_piece``), or the
    # value itself where a cited entry lists that very text beside its commands.
    # A registry value held by its name alone is written under the one key the entries
    # it cites give that name. Every surface writes it in place of ``value``; left out of
    # the dump else.
    recorded_as: SkipJsonSchema[str | None] = Field(
        default=None, exclude_if=lambda value: value is None
    )
    # Code's too: the entry of the program's own code that holds the whole command
    # creating the value (``reporting.own_commands``), whether no record of a run names
    # it, and whether every such command creates it on a host it names. ``None``, and left
    # out of the dump, anywhere else.
    created_in: SkipJsonSchema[list[str] | None] = Field(
        default=None, exclude_if=lambda value: value is None
    )
    in_no_run: SkipJsonSchema[bool | None] = Field(
        default=None, exclude_if=lambda value: value is None
    )
    created_on_named_host: SkipJsonSchema[bool | None] = Field(
        default=None, exclude_if=lambda value: value is None
    )


class CommandRow(BaseModel):
    """One command the sample accepts from its operator."""

    model_config = _STRICT_CONFIG

    id: str | None = None
    name: str
    description: str = ""
    evidence_refs: list[str] = Field(default_factory=list)


class CapabilityBullet(BaseModel):
    """One line of the analyst report's executive summary: a key capability, subject first."""

    model_config = _STRICT_CONFIG

    text: str
    evidence_refs: list[str] = Field(default_factory=list)


class TechniqueProcedure(BaseModel):
    """The one sentence saying how the sample carries out one published ATT&CK technique."""

    model_config = _STRICT_CONFIG

    technique_id: str
    procedure: str
    evidence_refs: list[str] = Field(default_factory=list)


class TechnicalAnalysis(BaseModel):
    """The report's technical-analysis spine (reference §8)."""

    model_config = _STRICT_CONFIG

    # Ordered steps from entry to steady state, the configuration table and the
    # command table: model-written, printed as written, absent when the report
    # model supplied none.
    execution_flow: list[FlowStep] = Field(default_factory=list)
    configuration: list[ConfigItem] = Field(default_factory=list)
    # The identifiers a responder searches a host for — names, paths, keys,
    # strings — as the report model read them, each citing its entry.
    host_identifiers: list[HostIdentifier] = Field(default_factory=list)
    commands: list[CommandRow] = Field(default_factory=list)
    command_and_control: TechnicalSubsection | None = None
    payloads: TechnicalSubsection | None = None
    packing_obfuscation: TechnicalSubsection | None = None
    cli_flags: list[CliFlag] = Field(default_factory=list)
    string_resolution: TechnicalSubsection | None = None
    discovery: TechnicalSubsection | None = None
    service_process_kill: ServiceProcessKill | None = None
    shadow_copy_destruction: list[str] = Field(default_factory=list)  # verbatim commands
    encryption_scheme: EncryptionScheme | None = None
    persistence_detail: TechnicalSubsection | None = None
    message_packet_structure: TechnicalSubsection | None = None
    evasion_antiforensics: TechnicalSubsection | None = None
    ransom_note: RansomNote | None = None
    # The analyst report's own prose (``reporting.composer_pro``): the summary's
    # capability bullets, the conclusion, the limitations paragraph and one
    # procedure per published technique. Model-written, printed as written; left
    # out of the dump while empty, so a report stored before them reads the same.
    capability_summary: list[CapabilityBullet] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    analyst_conclusion: TechnicalSubsection | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    analyst_limitations: TechnicalSubsection | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    technique_procedures: list[TechniqueProcedure] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # How the sample reaches other machines, and what it does to the data and the services.
    # Left out of the dump while there is no text, as the fields above.
    lateral_movement: TechnicalSubsection | None = Field(default=None, exclude_if=_without_text)
    impact: TechnicalSubsection | None = Field(default=None, exclude_if=_without_text)


class SubjectStep(BaseModel):
    """One step of a section on lateral movement or impact, as its writer gave it: where it
    takes effect, and whether a run shows it or the code alone."""

    model_config = _STRICT_CONFIG

    text: str
    where: Literal["this machine", "another machine"]
    seen: Literal["run", "code"]


class SubjectSection(BaseModel):
    """What stands behind the text of one of these sections (``TechnicalAnalysis``).

    ``open`` is what its writer could not establish: the bundle lists it, no report states it.
    ``shown`` and ``left_out`` name the functions and entries the writer was given and those
    there was no room for; ``not_offered`` counts those never offered for it.
    """

    model_config = _STRICT_CONFIG

    section: Literal["lateral_movement", "impact"]
    steps: list[SubjectStep] = Field(default_factory=list)
    open: list[str] = Field(default_factory=list)
    shown: list[str] = Field(default_factory=list)
    left_out: list[str] = Field(default_factory=list)
    not_offered: int = 0


class InventoryCall(BaseModel):
    """A call that ran and failed, as the limitations inventory holds it
    (``reporting.limitation_inventory``): the addresses it was asked for, the later calls
    that redid it (the run's one redo map), else each address a later call answered for."""

    model_config = _STRICT_CONFIG

    entry: str
    tool: str
    error: str = ""
    asked: list[int] = Field(default_factory=list)
    answered: list[tuple[int, str]] = Field(default_factory=list)
    redone_by: list[str] = Field(default_factory=list)


class InventoryStep(BaseModel):
    """A step the run made no call for, with the reason its entry gives."""

    model_config = _STRICT_CONFIG

    entry: str
    tool: str
    reason: str


class InventoryTool(BaseModel):
    """A tool the run could not offer, with the reason the run recorded."""

    model_config = _STRICT_CONFIG

    tool: str
    reason: str


class InventorySection(BaseModel):
    """One section of the sandbox report's index: its item count, or why it holds none
    (``unavailable``: the report lists it as unavailable from its sandbox; else the report
    does not carry it). ``moved``: the rows the platform moved out of it, by the channel
    they were moved to. ``regions`` and ``launcher``: how many of the items are dumped memory
    regions and rows the platform's own launcher left, where the index counts them apart from
    written files. Each is left out of the dump where there are none."""

    model_config = _STRICT_CONFIG

    name: str
    items: int | None = None
    unavailable: bool = False
    moved: dict[str, int] = Field(default_factory=dict, exclude_if=lambda value: not value)
    regions: int = Field(default=0, exclude_if=lambda value: not value)
    launcher: int = Field(default=0, exclude_if=lambda value: not value)


class InventoryCapture(BaseModel):
    """The packet capture an entry of the declared capture kind read."""

    model_config = _STRICT_CONFIG

    entry: str
    duration_s: float
    packets: int | None = None
    packets_read: int | None = None


class InventoryShortAnalysis(BaseModel):
    """A sandbox task the sandbox granted less analysis time than its detonation's submission
    asked, as the run's detonation record states both times (``environment.detonations``)."""

    model_config = _STRICT_CONFIG

    detonation: str
    task: str
    requested_seconds: int | float
    granted_seconds: int | float


class InventoryQuestion(BaseModel):
    """A question an analyst left open, and the listings of the routines it names: where
    ``listed`` holds every address it names, every routine it names has listed code;
    ``listed_after`` where each was listed after the analyst's last entry."""

    model_config = _STRICT_CONFIG

    agent: str = ""
    question: str
    reason: str
    cites: list[str] = Field(default_factory=list)
    addresses: list[int] = Field(default_factory=list)
    listed: list[tuple[int, list[str]]] = Field(default_factory=list)
    listed_after: bool = False
    # The functions that call one it names and whose code the run holds, with the entries of it.
    callers: list[tuple[int, list[str]]] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )

    @property
    def all_listed(self) -> bool:
        """Whether it names a routine and every routine it names has listed code."""
        return bool(self.addresses) and len(self.listed) == len(self.addresses)


class InventoryTable(BaseModel):
    """An analyst's table that types addresses, names or URLs which the words of its kind
    keep from being read as indicators: its kind and how many such rows it has."""

    model_config = _STRICT_CONFIG

    kind: str
    rows: int


class LimitationInventory(BaseModel):
    """What the run could not do, measured once from the ledger at report time.

    Built by ``reporting.limitation_inventory.build_inventory`` and read by the
    analyst report's section 11, the evidence bundle's limitations section, the
    composer's limitations bundle and the agreement round: each prints or shows
    what this record holds, from fixed templates citing entry ids, and none
    reads it again from the ledger.
    """

    model_config = _STRICT_CONFIG

    # Every ledger entry, as the run's evidence bounds count them.
    entries: int = 0
    # The entries trimmed to the budget, as the run's evidence bounds count them.
    trimmed: int = 0
    image_bases: list[int] = Field(default_factory=list)
    failed: list[InventoryCall] = Field(default_factory=list)
    # The steps the run made no call for, each with the reason its entry gives.
    steps_not_run: list[InventoryStep] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # Routines whose code an entry lists, the routines they call that no entry lists,
    # and the first of those on the path from a start the answers state, by rank.
    listed: int = 0
    # How many of the listed ones no entry keeps the whole code of.
    listed_in_part: int = Field(default=0, exclude_if=lambda value: not value)
    unread: int = 0
    unread_first: list[int] = Field(default_factory=list)
    # The functions the file's own table places in the program's own code, how many
    # of them no entry lists, and the first of those by what the index ties to them;
    # and the same of those the entries do not list whole.
    own_stated: int = Field(default=0, exclude_if=lambda value: not value)
    own_unread: int = Field(default=0, exclude_if=lambda value: not value)
    own_unread_first: list[int] = Field(default_factory=list, exclude_if=lambda value: not value)
    own_in_part: int = Field(default=0, exclude_if=lambda value: not value)
    own_in_part_first: list[int] = Field(default_factory=list, exclude_if=lambda value: not value)
    not_offered: list[InventoryTool] = Field(default_factory=list)
    withheld: int = 0
    recorded: list[str] = Field(default_factory=list)
    sandbox_observed: bool = False
    sandbox_entry: str = ""
    sandbox_sections: list[InventorySection] = Field(default_factory=list)
    capture: InventoryCapture | None = None
    questions: list[InventoryQuestion] = Field(default_factory=list)
    # Each sandbox task granted less analysis time than was asked.
    short_analyses: list[InventoryShortAnalysis] = Field(default_factory=list)
    # Each analyst's table with typed network values that were not read as indicators.
    tables_not_read: list[InventoryTable] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )


class C2Channel(BaseModel):
    """One command-and-control channel (reference §9)."""

    model_config = _STRICT_CONFIG

    name: str
    protocol: str | None = None
    encryption: str | None = None
    packet_layout: str | None = None
    beacon_format: str | None = None
    evidence_ref: str | None = None
    # The hosts, addresses or URLs the channel talks to, as the model wrote
    # them, and the entries it cited. The report prints each endpoint defanged
    # and says beside it whether the run may publish it.
    endpoints: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class RecoveredValue(BaseModel):
    """Which tool recovered one hidden value, from which entry, and where in the file.

    ``tool`` is ``floss`` (emulation) or ``decode_string_blobs`` (a static
    decoding of the file's own bytes); ``entry`` is the ledger entry that
    holds the tool's answer. ``scheme`` is FLOSS's string kind (``decoded``,
    ``stack``, ``tight``) or the decoder's scheme with any base64 layer under
    it (``xor8``, ``xor8+base64``); ``offset`` the decoded blob's file offset;
    ``functions`` the functions the tool names around the code that uses the
    text, and ``sites`` the addresses of that code. Each is what the tool's
    own answer states, or empty.
    """

    model_config = _STRICT_CONFIG

    tool: str
    entry: str = ""
    scheme: str = ""
    offset: str = ""
    functions: list[str] = Field(default_factory=list)
    sites: list[str] = Field(default_factory=list)
    # The calls the decoder joined a use of the text to, each in the words of
    # ``call_sites.passed_to_words`` ("the address of its encoded bytes is
    # argument 1 of the call at …; the frame slot …, given to that call as
    # argument 2, is then argument 2 of the call at …; it is not followed past
    # that call"); empty where it joined none, or on a record stored before it.
    passed_to: list[str] = Field(default_factory=list)
    # The tool's declared kind (``emulated_strings`` for emulation,
    # ``decoded_strings`` for a static decoder), which decides the words the
    # recovery is stated in, and the name published text gives the tool (its
    # declared display name). Empty on a record stored before they were
    # recorded, and then left out of the dump: such a record is read by its
    # tool's name (``legacy_tool_names``).
    kind: str = Field(default="", exclude_if=lambda value: not value)
    named: str = Field(default="", exclude_if=lambda value: not value)


class EmulatedStrings(BaseModel):
    """What only a recovering tool read in a run: network-shaped values and their entry.

    ``values`` maps a recovered value (lower case; a URL adds its host) to the
    entry that recovered it first — a FLOSS entry, or a ``decode_string_blobs``
    entry for an indicator the decoder read out of the file's bytes — with
    every value the static string sweep also read held out into ``plain``
    (value to the sweep's entry). ``recovered_by`` lists, for each value in
    ``values``, every tool that recovered it and where; a record stored before
    it existed has none, and its values are FLOSS's. ``partial`` says why the
    record may not be the run's whole, or is empty. ``spelled`` maps each value
    to the spelling the recovering tool wrote first: the keys are folded to
    match values, and a URL's path is case-sensitive, so a row the builder
    makes of a value carries the tool's spelling.
    """

    model_config = _STRICT_CONFIG

    values: dict[str, str] = Field(default_factory=dict)
    plain: dict[str, str] = Field(default_factory=dict)
    partial: str = ""
    recovered_by: dict[str, list[RecoveredValue]] = Field(default_factory=dict)
    spelled: dict[str, str] = Field(default_factory=dict)


class SecondSourceRead(BaseModel):
    """One entry of the run, and the values the publish rule asks as the file's text it holds.

    ``entry`` and ``tool`` (the name published text gives it) say which call;
    ``standing`` how it stands to a value taken from the file's text
    (``tool_kinds.second_source_standing``: ``observes``, ``rereads`` or
    ``undeclared``); ``cited`` whether an analyst's artefact or finding cites
    it. ``holds`` lists, lower case, each asked value its answer holds whole —
    a value the string sweep cut out of a longer token only where the answer
    holds it as a whole token of its own.
    """

    model_config = _STRICT_CONFIG

    entry: str
    tool: str
    standing: str
    cited: bool = False
    holds: list[str] = Field(default_factory=list)
    # On a read of a further detonation: each asked value its answer holds
    # whole only where it states that detonation's launch text
    # (``reporting.launch_echo``), which ``holds`` leaves out, and the
    # detonation. Empty, and left out of the dump, on every other entry.
    launch_echo: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    detonation: str = Field(default="", exclude_if=lambda value: not value)
    # On an entry that observes: each asked value it holds only in a
    # record that confirms nothing, by what that record is (a key of
    # ``stix_renderer.LEFT_OUT``). Empty, and left out of the dump, elsewhere.
    only_in: dict[str, list[str]] = Field(default_factory=dict, exclude_if=lambda value: not value)


class RowEntries(BaseModel):
    """A value of the IOC table, and the entries of the run whose answers hold it whole.

    ``kind`` and ``value`` as the table's row writes them; ``held_by`` the ids
    in the ledger's order, empty where the search read the run's answers and
    found the value in none (``reporting.row_entries``).
    """

    model_config = _STRICT_CONFIG

    kind: str
    value: str
    held_by: list[str] = Field(default_factory=list)


class LaunchValue(BaseModel):
    """One value a further detonation's launch text supplies, as the build found it in the run.

    ``value`` is the value folded as the rule compares it (lower case, ``/``
    read as ``\\``, no trailing separator); ``form`` says how the launch text
    supplies it (``whole``: it stands whole in it; ``variable``: it is a path
    of that detonation's reads that ends in what the launch text writes after
    an environment variable, whole or cut after a folder of that ending,
    ``through`` naming the variable; ``resolved``: the
    detonation resolved it for a host the launch text supplies, ``through``).
    ``held_by`` lists each entry of the run that holds it whole outside the
    reads of the detonations launched with it, outside what its own call
    asked for and with a call not given their launch text.
    """

    model_config = _STRICT_CONFIG

    value: str
    form: str = "whole"
    through: str = Field(default="", exclude_if=lambda value: not value)
    held_by: list[str] = Field(default_factory=list)


class LaunchedDetonation(BaseModel):
    """A further detonation whose launch the run records as honoured: its launch text, once, and
    each value that text supplies (:class:`LaunchValue`)."""

    model_config = _STRICT_CONFIG

    detonation: str
    launched_with: str
    values: list[LaunchValue] = Field(default_factory=list)


class PlatformGivenName(BaseModel):
    """A name the platform's launcher gave a member of an archive the run submitted.

    Read from the run's own upload record (``launch_launcher``,
    ``providers.launcher.build_launcher_archive``): ``name`` as the record
    writes it, ``given_to`` the member it names (``sample`` or ``launch
    script``), ``detonation`` the detonation the archive was submitted for
    (``d1``: the job's own) and ``launched_with`` the launch text the upload
    record states. ``held_by`` lists each entry of the run that holds the name
    whole outside the reads of the detonations whose archive holds it,
    outside what its own call asked for and with a call not given their launch
    text: the search ran, and found these.
    """

    model_config = _STRICT_CONFIG

    name: str
    given_to: str
    detonation: str
    launched_with: str = Field(default="", exclude_if=lambda value: not value)
    held_by: list[str] = Field(default_factory=list)


class CodeConstant(BaseModel):
    """A 32-bit value the sample stores in its own bytes that a tool read and named.

    Built from the ledger at build time (``reporting.code_constants``): a
    decoder's stated seed, kept in the header of each string it decoded, or a
    value the code compares with a computed hash to find a function or module by name.
    ``value`` is the number as the tool wrote it (``0x33629d40``), stored
    little-endian; ``meaning`` says what the tool read it as, in a few words, with the set a
    hash was resolved in when its row states one;
    ``entry`` and ``tool`` are the answer that states it; ``first_offset`` is
    the first file offset that answer gives for it and ``places`` how many it
    gives. ``role`` says which of the two it is: a drafted YARA rule matches on
    these bytes, a name hash only together with a seed
    (``detection_signatures``).
    """

    model_config = _STRICT_CONFIG

    value: str
    role: Literal["seed", "hash"]
    meaning: str
    entry: str = ""
    tool: str = ""
    first_offset: str = ""
    places: int = 0
    # The chance, by its answer's own figures, that a hash's reading arose by
    # chance (``code_constants.chance_of_matches``), kept for the draft built
    # in the same process; never serialised, so the report document carries
    # the words only, and ``None`` on a value read back from a stored report.
    _chance: float | None = PrivateAttr(default=None)
    # Whether the value was read from its answer in this process
    # (``code_constants.code_constants_from_ledger``); never serialised, so a
    # value read back from a stored report is ``False``: its answer's figures
    # are not kept, and a draft does not match on such a hash.
    _built: bool = PrivateAttr(default=False)

    @property
    def chance(self) -> float | None:
        return self._chance

    @chance.setter
    def chance(self, value: float | None) -> None:
        self._chance = value

    @property
    def built(self) -> bool:
        return self._built

    @built.setter
    def built(self, value: bool) -> None:
        self._built = value


class ExtractedAddress(BaseModel):
    """One address of an extracted item; ``alone`` where a field states it and nothing else.

    ``role`` is what the names it stands under say it is where none says it is
    the sample's own (``analysis.extracted_items.role_of``).
    """

    model_config = _STRICT_CONFIG

    kind: str
    value: str
    alone: bool = False
    port: int | None = None
    fields: list[str] = Field(default_factory=list)
    role: Literal["", "thing", "victim", "link", "note", "unnamed"] = Field(
        default="", exclude_if=lambda value: not value
    )


class ExtractedValue(BaseModel):
    """One value of an extracted item under the field the sandbox wrote it in.

    ``characters`` is a long text's whole length, of which ``value`` may hold a part.
    ``unplaced`` marks a path nothing says is the guest's: no place the item was found.
    """

    model_config = _STRICT_CONFIG

    field: str
    value: str
    characters: int | None = Field(default=None, exclude_if=lambda value: value is None)
    unplaced: bool = Field(default=False, exclude_if=lambda value: not value)


class ExtractedItem(BaseModel):
    """One item a sandbox extracted by itself (``analysis.extracted_items``).

    ``ids`` are the item's ids as ``sandbox_items`` serves it, one for each
    task and detonation that gave it, and ``entries`` the ledger entries they
    were read in. ``found`` says where, by the sandbox's own field, and
    ``family`` is the sandbox's label, no attribution of this run; ``ransom``
    says its own fields speak of a ransom.
    """

    model_config = _STRICT_CONFIG

    ids: list[str] = Field(default_factory=list)
    more_ids: int = 0
    entries: list[str] = Field(default_factory=list)
    listed: str = ""
    found: list[ExtractedValue] = Field(default_factory=list)
    more_places: int = 0
    family: list[str] = Field(default_factory=list)
    ransom: bool = Field(default=False, exclude_if=lambda value: not value)
    addresses: list[ExtractedAddress] = Field(default_factory=list)
    values: list[ExtractedValue] = Field(default_factory=list)
    texts: list[ExtractedValue] = Field(default_factory=list)
    left_out: dict[str, int] = Field(default_factory=dict)


class BoundValue(BaseModel):
    """A decoded text the code passes whole to an API argument of a known role.

    Built from the ledger at build time (``reporting.call_bindings``): the
    decoder's entry (``entry``) states the text, the blob's file offset, the
    place that loads it (``site``, in ``function``), the program's own routine
    that receives it (``decoder_call``) and the frame slot that routine was
    given, which a later call (``call_at``) receives as argument ``argument``:
    directly, or inside the function (``inside``) that the call at ``reaches``
    calls with it as argument ``reaches_argument``. The API
    that call makes is the import the file's table names, or the slot a
    function index entry names (``named_by``, with the ``slot``). The role,
    its kind and the parameter's name are the argument-role table's for that
    API. ``fall_through`` says the decoder followed the slot on the path where
    every conditional jump falls through.
    """

    model_config = _STRICT_CONFIG

    value: str
    kind: str
    role: str
    role_words: str = ""
    api: str
    argument: int
    parameter: str = ""
    entry: str
    tool: str = ""
    offset: str = ""
    site: str = ""
    function: str = ""
    decoder_call: str = ""
    call_at: str = ""
    inside: str = ""
    reaches: str = ""
    reaches_argument: int = 0
    slot: str = ""
    imported_as: str = ""
    named_by: str = ""
    fall_through: bool = False


class UnnamedStatement(BaseModel):
    """A statement of the finished report that names no evidence entry
    (``reporting.unnamed_statements``), as it is printed.

    ``where`` is the place it stands in and ``subject`` what a cell is about; ``nature`` is what
    it is as far as its words tell: a finding, advice, or what the report says of itself (the
    judge's decision, how far the analysis went). ``paragraph_cites`` are the entries its
    paragraph cites behind other sentences, which nothing says show this one.
    """

    model_config = _STRICT_CONFIG

    where: str
    statement: str
    subject: str = ""
    nature: Literal["finding", "advice", "report"] = "finding"
    paragraph_cites: list[str] = Field(default_factory=list)


class OpenPoint(BaseModel):
    """What the analysis left open, taken out of a section's prose (``reporting.open_points``).

    ``where`` is the place it stood in, ``text`` the sentence or the clause as written, ``left``
    what stayed of its sentence, and ``cites`` the entries its sentence cites that ``text`` does
    not name itself.
    """

    model_config = _STRICT_CONFIG

    where: str
    text: str
    left: str = ""
    cites: list[str] = Field(default_factory=list)


class ClaimNotDiscussed(BaseModel):
    """An analyst claim in force whose code locations or API names the body does not name.

    Listed by ``reporting.claim_coverage`` after the body is composed, with
    the claim as the analyst wrote it and what the check found: ``missing``,
    the names the body never names, as the claim wrote them; or, for a claim
    that names none, how many of its words the body carries.
    """

    model_config = _STRICT_CONFIG

    agent: str
    claim_number: int
    claim: str
    evidence_ref: str = ""
    confidence: float | None = None
    missing: list[str] = Field(default_factory=list)
    carried: int = 0
    named: int = 0
    counted: str = "names"
    # The round whose tool-less validation retry added the claim beside the
    # answer in force (``ClaimEvidence.added_by_retry_in_round``), or ``None``.
    added_by_retry_in_round: int | None = None
    # The first round whose revision carried the claim forward unwritten
    # (``ClaimEvidence.carried_since_round``), or ``None``.
    carried_since_round: int | None = None
    # The later wording of it that stands beside it (``ClaimEvidence.carried_beside``).
    # Left out of the serialised row when empty.
    carried_beside: str = Field(default="", exclude_if=lambda value: not value)
    # The lines of the debate that name the carried claim
    # (``ClaimEvidence.carried_contested_by``). Left out of the serialised row when empty.
    carried_contested_by: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    # Every technique id the claim names, in its order: a claim mapped to
    # several techniques is one row with all of them.
    technique_ids: list[str] = Field(default_factory=list)
    # Of those, the ids the catalogue does not have, and the ids an absence
    # claim kept when asked: each printed with the ATT&CK table's note.
    unverified_technique_ids: list[str] = Field(default_factory=list)
    absence_kept_technique_ids: list[str] = Field(default_factory=list)


class RuleStanding(BaseModel):
    """Where one matched rule stands in the run (``reporting.rule_match_standing``).

    One row a rule of one tool, whatever the kind of its answer: how many places in the
    code it matched at, whose code they lie in, how many of them an agent opened, and what
    the claims in force say of the match. A field that says nothing is left out of the
    serialised row.
    """

    model_config = _STRICT_CONFIG

    # The key of the evidence table that holds the rule's row, and the row's tool and rule.
    table: str
    tool: str = ""
    rule: str
    # The entries the rule matched in; of those, the ones about another file than the sample.
    entries: list[str] = Field(default_factory=list)
    elsewhere: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    techniques: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    # Its places in the sample's code; of those, how many an agent's answer shows the code of,
    # and of how many that is not known.
    places: int = 0
    opened: int = Field(default=0, exclude_if=lambda v: not v)
    not_known: int = Field(default=0, exclude_if=lambda v: not v)
    # Whether its answer says that it matched in sections without code alone.
    in_data: bool = Field(default=False, exclude_if=lambda v: not v)
    # Whether its tool declares where a row gives its places, and the rule's row gives none.
    no_place: bool = Field(default=False, exclude_if=lambda v: not v)
    # The texts its byte matches found that the statements behind a published technique hold.
    texts: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    # The agents that opened them, and the entries that hold the code.
    opened_by: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    opened_in: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    # Of its places, how many lie in functions the file's function table places in the
    # program's own code, and how many in functions stated to be outside it.
    own: int = Field(default=0, exclude_if=lambda v: not v)
    outside: int = Field(default=0, exclude_if=lambda v: not v)
    # The functions the places lie in, in words.
    where: str = Field(default="", exclude_if=lambda v: not v)
    # The claims in force that doubt or deny the match, and those that deny only the
    # technique it is tagged with, as a row says them.
    denied_by: str = Field(default="", exclude_if=lambda v: not v)
    technique_denied_by: str = Field(default="", exclude_if=lambda v: not v)
    # The claims that say the match is right and cite code of a place of it, and the other
    # claims that name the rule, or a place of it beside a word of its name.
    supported_by: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    named_by: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)


class QuotedLineRow(BaseModel):
    """A line a claim quotes beside an entry's id, and whether that text was found
    (``reporting.quoted_lines``): ``found`` or ``found shortened``, each also with ``only in
    the triage pack`` behind it, ``not found`` or ``not compared``."""

    model_config = _STRICT_CONFIG

    entry_id: str
    state: str


class ClaimInForceRow(BaseModel):
    """One analyst claim in force, whole, as the report lists it.

    Written by ``reporting.claim_coverage`` after the body is composed, one row
    per claim of every answer in force, in its answer's numbering. What the
    body lacks of a claim stands in ``claims_not_discussed`` under the same
    analyst and number. Each mark a claim does not carry is left out of the
    serialised row.
    """

    model_config = _STRICT_CONFIG

    agent: str
    claim_number: int
    claim: str
    evidence_ref: str = ""
    confidence: float | None = None
    # The marks of ``ClaimNotDiscussed``, read the same way.
    added_by_retry_in_round: int | None = Field(default=None, exclude_if=lambda v: v is None)
    carried_since_round: int | None = Field(default=None, exclude_if=lambda v: v is None)
    carried_beside: str = Field(default="", exclude_if=lambda v: not v)
    carried_contested_by: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    # The further detonations (``d2``…) made after the claim was last written
    # (``pipeline.detonation_scope``).
    written_before: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    # The mediator's rulings at the round limit (``ClaimEvidence.limit_rulings``).
    limit_rulings: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    technique_ids: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    unverified_technique_ids: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    absence_kept_technique_ids: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    # Why the claim names no technique, as written (``ClaimEvidence.technique_reason``).
    technique_reason: str = Field(default="", exclude_if=lambda v: not v)
    # Each line its evidence quotes beside an entry's id, in its order.
    quoted_lines: list[QuotedLineRow] = Field(default_factory=list, exclude_if=lambda v: not v)


class FlaggedStatement(BaseModel):
    """A sentence of the report model's that a check flagged and that stands as written.

    The sentence as the model wrote it, the finding's code, and what the check
    found in a few words (``credential theft``, ``T1003``). The renderers mark
    the sentence where it stands; the words are never changed.
    """

    model_config = _STRICT_CONFIG

    sentence: str
    code: str
    label: str = ""
    # False where the answer came by a path with no turn to ask on (structured
    # output): the mark then says the model was not asked. False too for a finding no
    # writer is ever asked about (``validation.RECORDED_ONLY_CODES``), whose mark says
    # only what the platform found.
    asked: bool = True
    # The one entry that holds the values its cited entries do not, where code found exactly
    # one: the analyst report cites it beside the entries the sentence names.
    right_entry: str = Field(default="", exclude_if=lambda value: not value)
    # A sentence the agreement round left out of the analyst report, a state of its own: the
    # places of that report it is left out of (``section_agreement.passages_of``), each that
    # prints the text in its writer's own words; empty for a sentence left standing. The
    # bundle prints the text whole (T-613).
    left_out: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)


# What the report says of a question the analyst asked of the run, in a fixed
# vocabulary, so a reader can tell an answer the evidence stands behind from a
# partial one, a negative bounded by what was looked at, a question this run
# could not settle, and one no run of this kind can. The report model picks the
# word (``reporting.question_round``); code refuses "established" with no
# answered entry behind it and "limited negative" with no record of what was
# looked at, and never turns an open question into an absence.
QuestionOutcome = Literal[
    "established",
    "partial",
    "limited_negative",
    "not_determinable",
    "out_of_scope",
]
QUESTION_OUTCOMES: tuple[str, ...] = get_args(QuestionOutcome)
# Each outcome as every surface prints it.
QUESTION_OUTCOME_WORDS: dict[str, str] = {
    "established": "established",
    "partial": "partial",
    "limited_negative": "limited negative",
    "not_determinable": "not determinable from this run",
    "out_of_scope": "out of scope",
}


class QuestionAnswer(BaseModel):
    """One question the analyst asked of the run, and what the report answers.

    ``outcome`` is the word the report stands by. Where the checks refused the
    report model's own word, ``answered`` keeps it and ``outcome`` is "not
    determinable from this run"; ``checks`` says, in the platform's words,
    what the checks found. ``looked_at`` is the coverage record a limited
    negative rests on: the entries of the calls that looked. ``open_questions``
    are the analysts' open questions the answer names, as "agent: question".
    """

    model_config = _STRICT_CONFIG

    question: str
    outcome: QuestionOutcome
    answer: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    looked_at: list[str] = Field(default_factory=list)
    open_questions: list[str] = Field(default_factory=list)
    answered: QuestionOutcome | None = Field(default=None, exclude_if=lambda value: value is None)
    checks: list[str] = Field(default_factory=list)


# What a ground of the verdict points to, in the judge's word.
HARM = "harm"
HARMLESS = "harmless"
OPEN = "open"


class VerdictGround(BaseModel):
    """One finding the judge says its verdict rests on, or that speaks against it.

    ``points_to`` is the judge's word (:data:`HARM`, :data:`HARMLESS`, :data:`OPEN`), ``""``
    where it gave none of them. ``shows`` are the words it copied from the answer of one of the
    entries, a tool's or the sample's text, or with ``from_summary`` from the platform's own line
    on it; with ``shows_each`` they are several texts, each of which stands there by itself.
    ``absent`` are the names the sentence denies and none of the entries holds.
    ``shows_nothing_of_it`` are entries the judge named beside the others that code did not find
    to show it. ``reason`` says why the ground is left out of the report, and is absent on one
    that stands.
    """

    model_config = _STRICT_CONFIG

    sentence: str
    evidence_ids: list[str] = Field(default_factory=list)
    points_to: Literal["harm", "harmless", "open", ""] = ""
    shows: str = Field(default="", exclude_if=lambda value: not value)
    from_summary: bool = Field(default=False, exclude_if=lambda value: not value)
    shows_each: bool = Field(default=False, exclude_if=lambda value: not value)
    absent: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    shows_nothing_of_it: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    reason: str = Field(default="", exclude_if=lambda value: not value)


class VerdictGrounds(BaseModel):
    """What the judge named when asked what its verdict rests on (``reporting.verdict_grounds``).

    ``verdict`` is the verdict it was asked about, ``standing`` the grounds the entries they name
    show, ``left_out`` the others, each with the reason, and ``not_read`` how many more its
    answers held. ``borne_out`` says whether a standing ground points where the verdict does.
    """

    model_config = _STRICT_CONFIG

    verdict: str
    standing: list[VerdictGround] = Field(default_factory=list)
    left_out: list[VerdictGround] = Field(default_factory=list)
    not_read: int = 0
    borne_out: bool = False


def outcome_words(outcome: Any) -> str:
    """An outcome as the report prints it; an unknown word as written."""
    return QUESTION_OUTCOME_WORDS.get(str(outcome or ""), str(outcome or ""))


class JudgeIndicator(BaseModel):
    """One value a judge indicator names: its IOC kind, the value, a hash's algorithm.

    ``indicator_patterns`` is the pattern of each judge indicator naming it
    that the export accepts, in the bundle's order, and ``indicator_types``
    the first type each claims, index for index; empty on a value stored
    before they were recorded.
    """

    model_config = _STRICT_CONFIG

    kind: str
    value: str
    algorithm: str = ""
    indicator_patterns: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    indicator_types: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)


def _answer_with_its_parts(value: Any, handler: ValidatorFunctionWrapHandler) -> Any:
    """A publish answer given as its parts is kept as given, parts and all; any other text is
    read as text (a row read from a stored file has none)."""
    return value if isinstance(value, PublishAnswer) else handler(value)


class ConsolidatedIOC(BaseModel):
    """One row of the consolidated, typed IOC table.

    ``value`` is live, like every other value in the JSON report: the
    human-readable renderings defang it by ``kind`` when they print it. A row
    stored before ``kind`` existed carries the value the old table wrote,
    already defanged, and is printed as stored.
    """

    model_config = _STRICT_CONFIG

    type: str  # SHA-256 / Domain / URL / IPv4 / Registry Key / Path / Mutex / Scheduled task / …
    description: str = ""
    value: str
    is_network: bool = False
    # The indicator kind the defanging and the publish rule are keyed on
    # (``domain``, ``ip``, ``url``, ``email``, ``path``, ``registry``, ``mutex``,
    # ``hash``, …), who recorded the row (``identity``, ``sandbox``,
    # ``analyst``, ``judge``, ``strings``, ``persistence``), what else is known
    # about it, and the one publish rule's answer: ``yes`` or ``no: <reason>``.
    # A refused row the table builds keeps the answer's parts
    # (``publish_parts.PublishAnswer``), which every reader composes from; it is
    # stored and served as its text.
    kind: str | None = None
    source: str | None = None
    context: str = ""
    published: Annotated[str | None, WrapValidator(_answer_with_its_parts)] = None
    # What the row is to every surface, set with ``published`` by the table
    # (``builder.ioc_table``): ``sample_identity`` (a digest of the sample's
    # own bytes), ``similarity`` (its imphash, ssdeep or TLSH, which also match
    # other files), ``indicator`` (a value an export carries as an indicator
    # when published) or ``listed`` (a value the report lists and no export
    # matches on). ``indicator_type`` is the STIX ``indicator-type-ov`` word
    # the export carries it under, or ``None`` when no export carries it. Every
    # surface reads the two from here and asks nothing of its own.
    role: Literal["sample_identity", "similarity", "indicator", "listed"] | None = None
    indicator_type: str | None = None
    # For a network value a tool recovered from text the sample hid: which
    # tool, its ledger entry and where in the file (``floss``, emulation;
    # ``decode_string_blobs``, a static decoding of the file's bytes). Empty
    # for every other row.
    recovered_by: str = ""
    # The ledger entries the run's record ties to the row: the entries an
    # analyst's listing cites, the entry a call binding was read in, the
    # entries of the tools that recovered a hidden network value, and for a
    # published row none of these name the entries whose answers hold its value
    # whole (``reporting.row_entries``). Only ids the report's evidence index
    # holds, in its order; absent when the record ties none
    # (``builder.ioc_table``).
    evidence_ids: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)
    # The detonations the value was observed in, where a further detonation
    # observed it (``ObservedIn``).
    observed_in: list[ObservedIn] = _observed_in()


class Figure(BaseModel):
    """A deterministic figure embedded in the report (reference Part V).

    ``content`` holds inline SVG (charts/diagrams) or ``<pre>`` text (Ghidra
    listings). No fake screenshots — every figure is generated from real data.
    """

    model_config = _STRICT_CONFIG

    id: str
    caption: str
    kind: Literal[
        "process_tree",
        "attack_matrix",
        "entropy_chart",
        "network_graph",
        "infection_chain",
        "execution_flow",
        "code_listing",
        "not_drawn",
    ]
    content: str  # inline SVG or <pre> HTML
    legend: str | None = None


class Conclusion(BaseModel):
    """Graded closing assessment, as stored by reports written before it was dropped.

    Nothing writes this now. A stored report's ``sophistication_rating`` is
    printed beside the verdict; its text restated the summary and is not.
    """

    model_config = _STRICT_CONFIG

    sophistication_rating: str | None = None  # e.g. "medium sophistication"
    text: str = ""


class KeyFinding(BaseModel):
    """One key-finding bullet, written by the report model with its citations."""

    model_config = _STRICT_CONFIG

    text: str
    evidence_ids: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Evidence-built sections
# ---------------------------------------------------------------------------


class EvidenceSection(BaseModel):
    """One report section built from what the tools and the agents produced.

    The typed blocks above model the shapes this project knew in advance: a PE
    section table, a process tree, a persistence mechanism. A tool server
    nobody has written yet produces shapes nothing here models, and a report
    that could only print what it modelled would silently drop them.

    So a section carries its own shape — a table, a key/value block, a list or
    a paragraph — and, more importantly, the ledger entry ids it was built
    from. ``evidence_ids`` is what makes the section checkable: a reader can
    ask the evidence endpoint for ``ev_0007`` and see the call the row came
    out of. A section with neither an evidence id nor a ``source`` naming the
    finding it came from is counted in the run summary and is a defect.
    """

    model_config = _STRICT_CONFIG

    key: str
    title: str
    kind: Literal["table", "kv", "text", "list"] = "text"
    columns: list[str] = Field(default_factory=list)
    rows: list[list[str]] = Field(default_factory=list)
    text: str = ""
    items: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    # Where the section came from: ``tool``, ``routing``, ``agent`` or
    # ``agent:<name>``. Read by the grounding check, which accepts a finding
    # source in place of an evidence id.
    source: str = ""
    # The one tool server every cited entry came from
    # (``reporting.section_servers``), when they agree on one. Derived where
    # the report is built and where a stored one is served; ``None`` is left
    # out of the dump, so a section without one dumps as it always did.
    source_server: str | None = Field(default=None, exclude_if=lambda value: value is None)


# The ``source`` of the "Open questions" section (``ledger_report``): what the
# analysts said they could not establish. An open question names an unknown,
# so a reader that looks for what the run saw, holds or grounds — the
# capability grounding, the value holders, the corroboration corpus — skips
# the section, and the ids it cites stand for nothing it found.
OPEN_QUESTION_SOURCE = "open_question"


def is_open_question_section(section: Any) -> bool:
    """Whether ``section`` is the "Open questions" section, read by its source."""
    return str(getattr(section, "source", "") or "").strip().lower() == OPEN_QUESTION_SOURCE


class EvidenceIndexRow(BaseModel):
    """One line of the report's index of the calls behind it.

    Deliberately without the output: the report says which call happened, how
    long it took and whether it worked, and the evidence endpoint serves what
    it returned. Embedding every output would put the whole ledger inside the
    report's JSONB column twice.
    """

    model_config = _STRICT_CONFIG

    id: str
    agent: str = ""
    server: str | None = None
    tool: str = ""
    ok: bool = True
    duration_ms: int = 0
    truncated: bool = False
    # The earlier entry a call the repeat guard answered without running
    # repeats; the row's own id for a call a guard answered with no tool run
    # and no earlier entry; ``None`` for a call that ran.
    repeated_of: str | None = None
    # The source the entry recorded its tool under (``LedgerEntry.source``),
    # which the report reads the tool's declaration by
    # (``reporting.tool_kinds``). ``None`` on a row of an entry written before
    # sources were recorded, and then left out of the dump, so a stored report
    # reads and dumps as it did.
    source: str | None = Field(default=None, exclude_if=lambda value: value is None)
    # The facts the entry stored when it was written (``LedgerEntry.facts``),
    # which the report reads the tool's kind, display name and paths by, so a
    # re-render reads what the worker read (``core.declared_reading``). ``None``
    # on a row of an entry that stored none, and then left out of the dump.
    facts: dict[str, Any] | None = Field(default=None, exclude_if=lambda value: value is None)
    # The role the calling agent's definition declared when the entry was
    # written (``LedgerEntry.agent_role``), which the console tab of a section
    # an operator's tool produced is read by (``reporting.section_tabs``).
    # ``None`` on a row of an entry written without one, and then left out.
    agent_role: str | None = Field(default=None, exclude_if=lambda value: value is None)
    # The console tab the calling agent's definition declared
    # (``LedgerEntry.agent_tab``), which places a section of an operator's
    # tool when its kind places none. ``None`` where none was, and left out.
    agent_tab: str | None = Field(default=None, exclude_if=lambda value: value is None)
    # Whether the entry is a reputation lookup whose arguments name only digests
    # that are none of the sample's: its answer is about another file. Left out
    # where false.
    of_another_file: bool = Field(default=False, exclude_if=lambda value: not value)
    # Whether the entry records a step the run made no call for
    # (``schemas.evidence.step_not_run``). Left out where false.
    not_run: bool = Field(default=False, exclude_if=lambda value: not value)
    # The further detonation the entry is the platform's read of, with its
    # launch (``ledger_projection.observed_mark``), which a value resting on
    # the entry is marked with (``detonation_marks.entry_marks``). Empty, and
    # left out, for every other entry.
    observed_in: list[ObservedIn] = _observed_in()


class ReputationAnswer(ReputationRecord):
    """One reputation lookup's answer in the report: its entry, its tool and its read record.

    The record the lookup's declaration read from the answer when the entry
    was written (``core.reputation.ReputationRecord``), so the Markdown
    renderer and the console read it as the worker read it, without settings.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    entry_id: str
    tool: str = ""
    # The keys the record's counts were read under and the counts it did not
    # read are the ledger's (``core.reputation.LEDGER_ONLY``): the report
    # carries none of them, in its dump or its schema, so a stored report and a
    # rebuilt one print one cell.
    names: SkipJsonSchema[dict[str, str]] = Field(default_factory=dict, exclude=True)
    unread: SkipJsonSchema[int | None] = Field(default=None, exclude=True)
    not_whole: SkipJsonSchema[list[str]] = Field(default_factory=list, exclude=True)


def _readable_reputation(value: Any) -> Any:
    """A stored report's reputation records, each one that cannot be read left out.

    One malformed record never costs the stored report: it is dropped with a
    warning, and a field a later version added is ignored (``extra="ignore"``).
    ``None`` (a report stored before the records), or a value that is not a
    list, reads as ``None``: the report is read the way a stored one is.
    """
    if value is None or not isinstance(value, list):
        return None
    from pydantic import ValidationError

    from malspark.core.logger import logger

    kept: list[Any] = []
    for raw in value:
        try:
            kept.append(ReputationAnswer.model_validate(raw))
        except ValidationError as exc:
            logger.warning(
                "report: a reputation record that cannot be read is left out (%d problems).",
                exc.error_count(),
            )
    return kept


def key_ordered(value: Any) -> Any:
    """``value`` with every mapping's keys in sorted order; lists keep theirs.

    A stored report's key order is the storage's, not a fact of the run:
    Postgres JSONB returns keys shorter first, a run export writes them
    sorted. Every rendering of a stored report reads it through this, so
    the served Markdown and HTML and the job package's ``report.md`` list
    a mapping's entries in one order, whichever store they were read from.
    """
    if isinstance(value, Mapping):
        return {key: key_ordered(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [key_ordered(item) for item in value]
    return value


# ---------------------------------------------------------------------------
# Top-level report
# ---------------------------------------------------------------------------


class MalwareReport(BaseModel):
    """Comprehensive malware analysis report — the public contract.

    Consumed by:
      - CLI ``--report`` flag (markdown render)
      - REST API (``/reports/{id}/full``)
      - Frontend tab UI (Identity / Static / Dynamic / Network / ...)
      - DB JSONB column ``analysis_reports.malware_report``
      - Enrichment worker (mutates ``network.*.reputation``, ``attribution.similar_samples``)
    """

    model_config = _PERMISSIVE_CONFIG

    @model_validator(mode="before")
    @classmethod
    def _launched_processes_state_their_place(cls, value: Any) -> Any:
        """A stored report's launched processes, read by the launch (:func:`_launch_marks_read`)."""
        return _launch_marks_read(value) if isinstance(value, dict) else value

    @property
    def own_texts(self) -> OwnTexts | None:
        return self._own_texts

    @own_texts.setter
    def own_texts(self, value: OwnTexts | None) -> None:
        self._own_texts = value

    @property
    def run_records(self) -> RunRecords | None:
        return self._run_records

    @run_records.setter
    def run_records(self, value: RunRecords | None) -> None:
        self._run_records = value

    def verdict_as_published(self) -> str:
        """The verdict's word, saying beside it that nobody gave it where nobody did."""
        from malspark.pipeline.outcome import verdict_as_published

        return verdict_as_published(self.verdict, self.verdict_not_given)

    schema_version: Literal["1.0"] = "1.0"
    generated_at: datetime = Field(default_factory=get_utcnow)

    # --- Verdict & severity ---
    verdict: Literal["Malware", "Suspicious", "Benign"] = "Suspicious"
    # Why no verdict was reached at all, when none was: a run stopped before
    # its verdict stage ran (``pipeline.stopped_run``). ``verdict`` above then
    # holds the schema's placeholder and every surface says "not assessed"
    # instead, with no judge named. ``None`` on every report a judge, or the
    # pipeline standing in for a judge that did not answer, gave a verdict.
    verdict_not_assessed: str | None = None
    # Why no judge gave the verdict above, where none did
    # (``pipeline.outcome.verdict_not_given``): the judge did not answer, or it
    # stated none and its bundle decides none. ``verdict`` then holds the
    # inconclusive word, which a consumer reads as before, and every surface
    # that prints it says beside it that nobody gave it. Left out of the dump
    # where a verdict was given, as on a report stored before the field.
    verdict_not_given: str | None = Field(default=None, exclude_if=lambda value: value is None)
    # ``None`` when nothing assessed a confidence — a verdict the pipeline
    # wrote itself because the judge never answered. It is not defaulted to
    # 0.0 for the same reason ``severity`` is not defaulted to "Informational":
    # a confidence of zero is an assessment, and printing one for a report that
    # has none says the run was certain it knew nothing.
    overall_confidence: Annotated[float | None, Field(ge=0.0, le=1.0)] = None
    malware_category: str | None = None
    # ``None`` when the judge assessed no severity. It is not defaulted to
    # "Informational": an unassessed report and a report assessed as harmless
    # are different findings, and a default would print the second for the first.
    severity: SeverityAssessment | None = None

    # --- Degraded-run signalling ---
    # True when the run had little or no analyst data — every LLM analyst
    # errored, the sandbox was unreachable, the container could not be opened.
    # The judge is told the same reasons in its verdict prompt and sets its
    # confidence knowing them; the report renders a prominent banner so a
    # reader sees why. ``degradation_reasons`` carries the human-readable list.
    degraded_mode: bool = False
    degradation_reasons: list[str] = Field(default_factory=list)
    # What the operator's configuration left out — a key never set, a server
    # switched off, a tool a shared server withholds by policy. It cost the
    # run no evidence its configuration would give, so it is listed apart and
    # never draws the banner (``pipeline.operator_choice``). Left out of the
    # JSON when empty, so a report stored before the field existed reads as it did.
    operator_choices: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)

    # --- Identification ---
    identity: SampleIdentity

    # --- Deterministic analyses ---
    static: StaticAnalysis | None = None
    # The phrase groups of the directed-text families the pack's pass found
    # (``ledger_projection.directed_text_from_ledger``), apart from ``static``
    # so they add no static block to a run that has none. Left out of the JSON
    # when there are none, so a report stored before the field existed, or one
    # with nothing found, reads as it did.
    directed_text: list[DirectedText] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    dynamic: DynamicBehavior | None = None
    network: NetworkIOCs | None = None
    persistence: list[PersistenceMechanism] = Field(default_factory=list)
    capability_matrix: list[CapabilityCell] = Field(default_factory=list)
    # The published technique list. Every other technique surface is built from
    # it — the report's ATT&CK section, its References, the STIX
    # attack-patterns, ``/reports/{id}/mitre`` — so a technique appears in all
    # of them or in none, and an id the ATT&CK check rejected appears in none.
    ttp_mappings: list[TTPMapping] = Field(default_factory=list)
    # The name of each tactic a rule's technique is under, by tactic id, as the
    # ATT&CK catalogue of the run gives it: such a technique may have no row
    # above that carries its tactic's name (``capability_matrix.tactic_names``).
    # Left out of the stored report when empty.
    tactic_names: dict[str, str] = Field(default_factory=dict, exclude_if=lambda value: not value)
    # What the judge named as an attack-pattern without naming a technique id,
    # after being asked for one. A behaviour, reported as a behaviour: it is
    # never published as an ATT&CK technique, and it is not dropped either.
    unmapped_behaviours: list[str] = Field(default_factory=list)
    # ATT&CK's own mitigations, detection strategies and data components for
    # each published technique, from the cached bundles. Empty when no bundle
    # is cached or ATT&CK lists nothing for the technique.
    attck_defense: list[AttckDefenseRow] = Field(default_factory=list)
    # The ATT&CK release those rows were read from; empty when there are none.
    attck_defense_version: str = ""

    # --- Attribution ---
    attribution: FamilyAttribution = Field(default_factory=FamilyAttribution)

    # --- LLM-generated narrative ---
    executive_summary: str = ""
    # Three to six bullets the report leads with, from the same narrative
    # round as the summary. Empty when the report model wrote none.
    key_findings: list[KeyFinding] = Field(default_factory=list)
    # Written by no code now: the technical-analysis subsections carry what
    # these paragraphs used to. Kept so a report stored before the change
    # still prints its paragraphs, under the technical analysis's lead-in.
    capabilities_narrative: list[str] = Field(default_factory=list)
    defensive_recommendations: list[DefensiveRecommendation] = Field(default_factory=list)

    # --- Detection content ---
    detection_signatures: list[DetectionRule] = Field(default_factory=list)
    # The formats a draft was not built in, each with why. Left out of the
    # dump when empty, so a report stored before the record dumps as it did.
    drafts_not_built: list[DraftNotBuilt] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )

    # The program's own functions, where the run's function index states them.
    # ``None``, and left out of the dump, where it states none and on a report
    # stored before the field existed.
    own_functions: OwnFunctions | None = Field(default=None, exclude_if=lambda value: value is None)

    # The texts only the program's own functions refer to, kept for the draft
    # built in the same process (``reporting.own_texts``); never serialised, so
    # a report read back from storage has none and its draft no group of them.
    _own_texts: OwnTexts | None = PrivateAttr(default=None)

    # What the sandbox's answers and reports hold, kept likewise: whether a value no event
    # was read of is named in a record at all (``reporting.recorded_events``).
    _run_records: RunRecords | None = PrivateAttr(default=None)

    # How each task of a further detonation ran the sample, by the detonation's
    # name: the tasks under ``launch_facts.WITH``, ``WITHOUT`` and
    # ``UNSETTLED``, as the platform's reads of it state them. Printing reads
    # it. Empty, and left out of the dump, where no read states it and on a
    # report stored before the field existed.
    launch_by_task: dict[str, dict[str, list[str]]] = Field(
        default_factory=dict, exclude_if=lambda value: not value
    )

    # --- Pipeline observability ---
    run_summary: dict[str, Any] = Field(default_factory=dict)
    negotiation_summary: dict[str, Any] = Field(default_factory=dict)

    # --- IOC export ---
    stix_bundle_extended: dict[str, Any] = Field(default_factory=dict)
    # The values the judge's own indicators name, one per single-comparison
    # pattern, as the judge wrote them. Read by the IOC table and ``/iocs``,
    # which ask the one publish rule of each exactly as the export does; empty
    # on a report stored before the field existed.
    judge_indicators: list[JudgeIndicator] = Field(default_factory=list)
    # The report model's sentences a capability or rule-match check asked
    # about and the retry left standing, marked in place by the renderers;
    # empty on a report stored before the field existed.
    flagged_statements: list[FlaggedStatement] = Field(default_factory=list)
    # The analyst claims in force the body neither cites nor discusses, listed
    # after the body is composed (``reporting.claim_coverage``) and printed in
    # a section of their own; empty on a report stored before the field existed.
    claims_not_discussed: list[ClaimNotDiscussed] = Field(default_factory=list)
    # Every analyst claim in force, whole, which the bundle lists. Left out of the
    # dump when empty: a run with no claim, or a report stored before the field existed.
    claims_in_force: list[ClaimInForceRow] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # The statements that name no evidence entry, read off the finished report where the
    # statement check did not run (``reporting.unnamed_statements``), which the bundle lists.
    # Left out of the dump when empty.
    statements_without_entry: list[UnnamedStatement] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # What the analysis left open, taken out of the sections' prose once it was finished
    # (``reporting.open_points``), which the bundle lists. Left out of the dump when empty: a
    # report stored before the field existed prints as it did.
    open_points: list[OpenPoint] = Field(default_factory=list, exclude_if=lambda value: not value)
    # Per matched rule a claim in force doubts or denies, those claims by their labels
    # (``pipeline.rule_match_statements.denials_by_rule``), printed in the rule's
    # rows. Left out of the dump when empty.
    denied_rule_matches: dict[str, str] = Field(
        default_factory=dict, exclude_if=lambda value: not value
    )
    # Where every matched rule stands in the run (``reporting.rule_match_standing``), printed
    # in the rule's rows. Left out of the dump when empty: a run no rule matched in, or a
    # report stored before the field existed.
    rule_standings: list[RuleStanding] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # What the run could not do, measured once from the ledger before the report's
    # prose is written (``reporting.limitation_inventory``). ``None``, and left out of
    # the dump, on a report stored before it existed, which renders as it did.
    limitation_inventory: LimitationInventory | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    # The questions the analyst asked of the run when submitting it, each with
    # the report's answer (``QuestionAnswer``). Left out of the dump when none
    # was asked, so a report stored before the field, or of a job asked
    # nothing, reads and dumps as it did.
    question_answers: list[QuestionAnswer] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # What the judge says the verdict rests on, each ground held to the entries it names
    # (``reporting.verdict_grounds``). ``None``, and left out of the dump, where the judge was
    # not asked or did not answer, and on a report stored before the field existed.
    verdict_grounds: VerdictGrounds | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    # For each technique a signature rule of this run asserted, the rules, how
    # many of each rule's own strings matched and the asserting layer that
    # matched it (``{"rule", "strings", "source"}``; a row stored before
    # ``source`` is the shipped signature tool's), as the scan answered. Read by
    # the ATT&CK table's "rule match only" note and by the capability
    # grounding; empty on a report stored before it existed.
    rule_match_strings: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    # What emulation alone recovered, built from the ledger's FLOSS and strings
    # entries at build time; ``None`` on a report stored before it existed,
    # which is then read from its kept section rows and said to be partial.
    emulated_strings: EmulatedStrings | None = None
    # How each entry of the run stands to the values the publish rule asks as
    # the file's text, built from the ledger at build time
    # (``stix_renderer.second_source_reads``), so the IOC table, the feed and
    # the export decide from one record. ``None``, and left out of the dump,
    # on a report stored before it existed, which is read from its sections.
    second_source_reads: list[SecondSourceRead] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    # The entries of the run that hold each published value of the IOC table,
    # and each network value it lists, whose row no other record ties to an
    # entry, built from the ledger at build time (``reporting.row_entries``):
    # the table's rows take their ``evidence_ids`` from it. ``None``, and left
    # out of the dump, on a report stored before it existed.
    row_entries: list[RowEntries] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    # Each further detonation whose launch the run records as honoured, its
    # launch text once, with each value that text supplies and the entries of
    # the run that hold it beside the reads of the detonations launched with
    # it, built from the ledger at build time (``reporting.launch_echo``): what
    # the publish rule asks where it would publish a value. Empty, and left out
    # of the dump, on a run with one detonation and on a report stored before
    # it existed.
    launch_values: list[LaunchedDetonation] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # Each name the platform's launcher gave a member of an archive the run
    # submitted, read from the run's upload records, with the entries of the
    # run that hold it beside the reads of the detonations the archives were
    # submitted for, built from the ledger at build time
    # (``reporting.platform_names``), in detonation order: what the publish
    # rule asks where it would publish a file or stream value of that name.
    # Empty, and left out of the dump, on a run that submitted no such archive
    # and on a report stored before it existed, of which the rule says nothing.
    platform_given_names: list[PlatformGivenName] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # Each decoded text the code passes whole to an API argument of a known
    # role, with the chain that binds it, built from the ledger at build time
    # (``reporting.call_bindings``). Empty, and left out of the dump, on a
    # report stored before it existed or a run that bound none.
    bound_values: list[BoundValue] = Field(default_factory=list, exclude_if=lambda value: not value)
    # What the sandbox extracted by itself, in every detonation, each item once
    # (``reporting.extracted_record``): the table beside the configuration, the
    # note's text and the rows of source ``extracted`` are read from it. Empty,
    # and left out of the dump, on a report stored before it existed or a run
    # whose sandbox extracted nothing; ``extracted_left_out`` counts the items
    # the reading did not record.
    extracted: list[ExtractedItem] = Field(default_factory=list, exclude_if=lambda value: not value)
    extracted_left_out: int = Field(default=0, exclude_if=lambda value: not value)
    # Each 32-bit value the sample stores that a tool read as a decoder's seed
    # or a name hash, built from the ledger at build time
    # (``reporting.code_constants``): what a drafted YARA rule matches on
    # beside the published indicators. Empty, and left out of the dump, on a
    # report stored before it existed or a run whose tools read none.
    code_constants: list[CodeConstant] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # For every value an analyst's artifact lists, lower-cased: the tool
    # answers of the run that hold it whole, as ``(entry id, tool)``, and an
    # empty list when the ledger search found none. Built at build time from
    # the whole ledger; ``None`` on a report stored before it existed, whose
    # kept tool sections are then searched instead.
    tool_sightings: dict[str, list[tuple[str, str]]] | None = None
    # For the same values: the entries whose call arguments hold the value, so
    # their answer holds it because it was asked about it — a lookup's echo, a
    # search that returns its own query. Not sightings; stated in the reason
    # so the report never says no tool saw a value an answer holds.
    tool_queries: dict[str, list[tuple[str, str]]] | None = None
    # The successful answers that search could not read, as ``(entry id, tool)``: the
    # byte budget kept no text of them and the run's own copy holds none. Left out of
    # the dump where it read every one.
    answers_not_searched: list[tuple[str, str]] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    # For the ones of them no answer holds: the capture entries that hold the
    # value only among the names and requests a conversation's packets carried,
    # the client's own text, which decide nothing (``reporting.asked_names``).
    # Not sightings; stated as the queries are. Left out of the dump where none.
    peers_asked: dict[str, list[tuple[str, str]]] = Field(
        default_factory=dict, exclude_if=lambda value: not value
    )
    misp_attributes: list[dict[str, Any]] | None = None

    # --- References ---
    references: list[ExternalReference] = Field(default_factory=list)

    # --- Captured tool evidence ---
    # Per-agent list of captured ReAct tool outputs (decompiled functions,
    # crypto constants, emulation/dataflow traces) — the durable raw material
    # the report Composer grounds the deep technical spine in. Size-capped
    # upstream (see ``schemas.tool_evidence``); kept out of the STIX / FP-linter
    # paths. Empty on legacy rows and mock runs.
    technical_evidence: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)

    # --- Sections built from the evidence ledger ---
    # Everything the tools and the agents produced that the typed blocks above
    # have no field for, each carrying the ledger ids it was built from. The
    # renderers print these after the typed sections; ``evidence_index`` is the
    # list of calls behind them, without their outputs.
    sections: list[EvidenceSection] = Field(default_factory=list)
    evidence_index: list[EvidenceIndexRow] = Field(default_factory=list)
    # Every reputation answer the run's lookups gave, as each lookup's
    # declaration read it when its entry was written (``core.reputation``), in
    # ledger order. ``None`` on a report stored before the records, and then
    # left out of the dump, so a stored report reads and dumps as it did and
    # its readers read it the way they always did (``core.legacy_reputation``);
    # an empty list says the run's lookups established nothing.
    reputation: Annotated[list[ReputationAnswer] | None, BeforeValidator(_readable_reputation)] = (
        Field(default=None, exclude_if=lambda value: value is None)
    )
    # The network values the last enrichment left unasked because the
    # operator's per-kind lookup cap was reached (``EnrichmentNotAsked``).
    # ``None`` where none was left (and on a report stored before the field),
    # and then left out of the dump, so a stored report reads and dumps as it did.
    enrichment_not_asked: list[EnrichmentNotAsked] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    # The stored ledger's seal and the amendments chained onto it since,
    # written by the worker when the run is stored and by an enrichment that
    # changes the stored report afterwards (``app.services.ledger_chain``).
    # Never built in the run, so no model sees them; ``None`` on a report
    # stored before sealing existed, and then left out of the dump.
    ledger_seal: dict[str, Any] | None = Field(default=None, exclude_if=lambda value: value is None)
    ledger_amendments: list[dict[str, Any]] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    # --- Professional-report front-matter & spine ---
    # All additive/optional. Deterministic extractors fill front_matter /
    # version_history / consolidated_iocs; the section-wise Composer fills the
    # prose (execution flow, technical spine, background, C2). Empty/None until those
    # steps populate them — legacy consumers ignore unknown fields.
    front_matter: ReportFrontMatter | None = None
    version_history: list[VersionHistoryEntry] = Field(default_factory=list)
    tlp: TLPLevel = "CLEAR"
    intro_background: str = ""
    technical_analysis: TechnicalAnalysis | None = None
    # Beside the technical analysis, not in it: every text in there counts as told to the
    # reader (``claim_coverage``), and what a writer left open is not.
    subject_sections: list[SubjectSection] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    c2_channels: list[C2Channel] = Field(default_factory=list)
    # Written by no code now; a stored report keeps its sophistication rating.
    conclusion: Conclusion | None = None
    consolidated_iocs: list[ConsolidatedIOC] = Field(default_factory=list)
    figures: list[Figure] = Field(default_factory=list)
    appendices: list[str] = Field(default_factory=list)
    disclaimer: str | None = None
    acknowledgements: str | None = None


# Resolve the recursive ``ProcessNode.children`` forward reference.
ProcessNode.model_rebuild()
