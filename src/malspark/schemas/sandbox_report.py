"""The neutral sandbox report every sandbox reader produces.

``SandboxReport`` is the one form every consumer reads, whichever sandbox
produced the report: the target and its hashes, the processes and their tree,
the behaviour and API calls, the signatures (with the scale their format
declares), the network flows, DNS and HTTP, the dropped files, the extracted
configurations and payloads, the memory and process dumps, the IDS alerts,
the sections the sandbox cannot produce, and the ``channels`` and ``extras``
for anything with no declared place of its own. The readers that fill it are
registered (``providers.sandbox.readers``); the document every consumer reads
is laid out from it by ``schemas.sandbox_document``.

Every model here is deliberately permissive: ``model_config =
ConfigDict(extra="ignore")`` so an unexpected sandbox field never breaks
ingestion, and every collection defaults to empty rather than ``None`` so a
consumer can iterate a fresh ``SandboxReport()`` without a null check.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import deque
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, cast
from urllib.parse import SplitResult, urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    ValidatorFunctionWrapHandler,
    field_validator,
    model_serializer,
)

from malspark.core.legacy_tool_tables import STORED_LINEAGE_MARKER_FORMAT
from malspark.core.report_formats import SignatureScale, reader_display_name
from malspark.schemas.sandbox_document import (
    DNS_NAME_KEYS,
    GROUP_ROWS_KEY,
    LAUNCHER_ATTRIBUTION_KEY,
    LAUNCHER_FILES_KEY,
    LAUNCHER_SIGNATURES_CHANNEL,
    LINEAGE_KEY,
    MEMBER_FACT_KEY,
    PROCESS_PARENT_KEYS,
    UNATTRIBUTED_SIGNATURES_KEY,
    UNPLACED_MEMBER_FILES_KEY,
    UNSETTLED_LAUNCHER_FILES_KEY,
    dns_row_name,
    kept_source,
    pid_of,
    signature_pids,
    stated_id,
)
from malspark.schemas.sandbox_document import (
    SUMMARY_KEYS as _DOCUMENT_SUMMARY_KEYS,
)
from malspark.schemas.signature_indicators import IndicatorFields


def _int(value: Any) -> int:
    """Best-effort int coercion; malformed sandbox data becomes ``0``, never a crash."""
    try:
        return int(value or 0)
    except (TypeError, ValueError, OverflowError):
        return 0


def _rows(value: Any) -> list[dict[str, Any]]:
    """Keep only the dict entries of a possibly-mixed sandbox-report array."""
    return [row for row in _list(value) if isinstance(row, dict)]


def _list(value: Any) -> list[Any]:
    """``value`` when it is a list, else nothing: a block of the wrong shape holds no rows."""
    return value if isinstance(value, list) else []


def _as_str_list(value: Any) -> list[str]:
    """Coerce a sandbox field that is sometimes a list, sometimes a scalar, to ``list[str]``."""
    if isinstance(value, list):
        return [str(v) for v in value if v not in (None, "")]
    return [str(value)] if value else []


def _dict_identity_or_validate(value: Any, handler: ValidatorFunctionWrapHandler) -> dict[str, Any]:
    """Return ``value`` unchanged when it is already a dict; otherwise validate normally.

    This is the narrow fix a bare ``SkipValidation[dict[str, Any]]`` does not
    give: a source's own blocks are held by identity (a report's ``raw``, the
    parts a reader keeps as published), but ``SkipValidation`` accepts
    *anything* — a string, a list, ``None`` — and would hand it on as if it
    were a report. A dict still passes through untouched (same object, no
    pydantic-core rebuild); anything else still goes through the ordinary
    ``dict[str, Any]`` validator and still raises ``ValidationError``.
    """
    if isinstance(value, dict):
        return value
    return cast("dict[str, Any]", handler(value))


def _without_empty(
    model: BaseModel, handler: SerializerFunctionWrapHandler, fields: tuple[str, ...]
) -> Any:
    """The model's dump without the ``fields`` that hold nothing.

    The places a reader fills only for some sandboxes: a report stored before
    they existed, and a report from a reader that never fills them, dump as
    they always did.
    """
    dumped = handler(model)
    if isinstance(dumped, dict):
        for name in fields:
            if name in dumped and not dumped[name]:
                del dumped[name]
    return dumped


class SandboxTarget(BaseModel):
    """The sample identity a sandbox detonated."""

    model_config = ConfigDict(extra="ignore")

    sha256: str = ""
    md5: str = ""
    name: str = ""
    file_type: str = ""
    mime_type: str = ""
    size: int = 0
    # The other digests a sandbox computed for the sample, where it says.
    sha1: str = ""
    sha512: str = ""
    ssdeep: str = ""

    @model_serializer(mode="wrap")
    def _dump(self, handler: SerializerFunctionWrapHandler) -> Any:
        return _without_empty(self, handler, ("sha1", "sha512", "ssdeep"))


class SandboxProcess(BaseModel):
    """One process in the sandbox's flat process list (parent/child ids only)."""

    model_config = ConfigDict(extra="ignore")

    pid: int = 0
    ppid: int = 0
    name: str = ""
    command_line: str = ""
    first_seen: str = ""
    calls: list[dict[str, Any]] = Field(default_factory=list)
    # The fields the sandbox wrote on the process that the fields above do not
    # hold, under the sandbox's own names: read, never dropped.
    extra: dict[str, Any] = Field(default_factory=dict)

    @model_serializer(mode="wrap")
    def _dump(self, handler: SerializerFunctionWrapHandler) -> Any:
        return _without_empty(self, handler, ("extra",))


class SandboxSignatureRow(BaseModel):
    """One sandbox signature hit, marks carried through unprocessed."""

    model_config = ConfigDict(extra="ignore")

    name: str = ""
    description: str = ""
    # ``None`` where the sandbox gave a severity no number or declared rung
    # reads (its word is then kept in ``extra``): unknown, never 0.
    severity: int | None = None
    marks: list[Any] = Field(default_factory=list)
    ttp_tags: list[str] = Field(default_factory=list)
    # The processes the hit was seen in, as pid texts, where the reader's
    # source names them by a field the marks' own process id is not read from
    # (``schemas.sandbox_document.signature_pids`` reads those). Empty where
    # it names none, and then left out of the dump.
    pids: list[str] = Field(default_factory=list)
    # The hit's indicators in the neutral form
    # (``schemas.signature_indicators``), where a reader that reads a mapping
    # read them; empty for every other reader, and then left out of the dump.
    indicators: list[dict[str, Any]] = Field(default_factory=list)
    # The signature's other fields, under the sandbox's own names.
    extra: dict[str, Any] = Field(default_factory=dict)

    @model_serializer(mode="wrap")
    def _dump(self, handler: SerializerFunctionWrapHandler) -> Any:
        return _without_empty(self, handler, ("pids", "indicators", "extra"))


class SandboxDnsRequest(BaseModel):
    """One DNS request a sandbox recorded asking one or more names: the structural form.

    A reader that saw one DNS message ask several names fills one of these (in
    ``SandboxNetwork.dns_requests``) rather than writing a row per name and
    linking them itself: the document's one chokepoint
    (``schemas.sandbox_document.dns_rows``) writes the request's rows, the
    request's answers and other fields once on its first name's row, and mints
    the links between them. Each name then reads the answers for its own name
    and alias chain, and every answer that names no name
    (``schemas.sandbox_document.DnsAnswers``), so a request grouped wrongly can
    never credit a named answer to another name.

    ``questions`` holds each asked name as its row's own fields (``request``,
    the name, and ``type``, the record type asked for); ``answers`` the
    request's answers as the reader writes them (each ``data``, and the
    ``name`` it answers and its ``type`` where the sandbox says); ``extra`` the
    request's other fields.
    """

    model_config = ConfigDict(extra="ignore")

    questions: list[dict[str, Any]] = Field(default_factory=list)
    answers: list[Any] = Field(default_factory=list)
    extra: dict[str, Any] = Field(default_factory=dict)


class SandboxNetwork(BaseModel):
    """Network IOC rows, carried through close to their sandbox shape.

    ``domains`` is ``list[str | dict[str, Any]]`` rather than a strict
    ``list[dict]`` because a CAPE report emits both shapes for that one array
    (a bare hostname string, or a ``{"domain": ...}`` row).
    """

    model_config = ConfigDict(extra="ignore")

    dns: list[dict[str, Any]] = Field(default_factory=list)
    http: list[dict[str, Any]] = Field(default_factory=list)
    tcp: list[dict[str, Any]] = Field(default_factory=list)
    udp: list[dict[str, Any]] = Field(default_factory=list)
    hosts: list[dict[str, Any]] = Field(default_factory=list)
    domains: list[str | dict[str, Any]] = Field(default_factory=list)
    tls: list[dict[str, Any]] = Field(default_factory=list)
    # ICMP is rarer than the rest and is exactly why it is modelled: a sample
    # whose only outbound traffic is an ICMP probe used to render as a sample
    # with no network activity at all.
    icmp: list[dict[str, Any]] = Field(default_factory=list)
    pcap_local_path: str | None = None
    # The DNS requests a reader expresses structurally (:class:`SandboxDnsRequest`),
    # written into the document's DNS rows after ``dns`` by its chokepoint.
    dns_requests: list[SandboxDnsRequest] = Field(default_factory=list)

    @model_serializer(mode="wrap")
    def _dump(self, handler: SerializerFunctionWrapHandler) -> Any:
        return _without_empty(self, handler, ("dns_requests",))


class SandboxReport(BaseModel):
    """The sandbox-agnostic report. ``provider``/``source_format`` are the one
    thing every reader needs and nothing can infer, so they are the two
    required fields; everything else defaults to empty.

    ``source_format`` is the id of the registered reader that read the report
    (``providers.sandbox.readers``)."""

    model_config = ConfigDict(extra="ignore")

    provider: str
    source_format: str = Field(min_length=1)
    task_id: str = ""
    target: SandboxTarget = Field(default_factory=SandboxTarget)
    processes: list[SandboxProcess] = Field(default_factory=list)
    apistats: dict[str, dict[str, int]] = Field(default_factory=dict)
    generic_events: list[dict[str, Any]] = Field(default_factory=list)
    signatures: list[SandboxSignatureRow] = Field(default_factory=list)
    network: SandboxNetwork = Field(default_factory=SandboxNetwork)
    dropped_files: list[dict[str, Any]] = Field(default_factory=list)
    # list[str], not list[dict]: the real shape is behavior.summary.keys, a
    # flat array of registry-path strings (confirmed against every one of the
    # 97 real reports under data/cape_reports/ — 139,056 string entries, zero
    # dicts). A dict-only filter here would silently drop all of it, the same
    # mistake ``file_writes`` had below.
    registry: list[str] = Field(default_factory=list)
    # Everything a sandbox reports that this schema has no field for, kept
    # rather than dropped. ``registry`` above is the Windows-only channel this
    # project grew first; a Linux guest publishes systemd units and syscalls,
    # an Android one permissions and receivers, a macOS one launchd jobs, and
    # none of those had anywhere to land. Keys are namespaced by platform
    # ("android.permissions", "linux.systemd", "macos.launchd") so two
    # sandboxes cannot collide on a bare word, and rows stay close to the
    # shape the sandbox published them in.
    # Each channel's rows, or one block a reader keeps whole (a mapped
    # report's unnamed block), held as the sandbox published it.
    channels: dict[str, Any] = Field(default_factory=dict)
    screenshots: list[dict[str, Any]] = Field(default_factory=list)
    cti: dict[str, Any] = Field(default_factory=dict)
    # The sections this sandbox structurally cannot produce, by the platform's
    # own section ids (``SECTION_IDS``: ``api_calls``, ``events``,
    # ``registry`` …), never a sandbox's own words; a report stored before
    # the ids were normalised is read through ``LEGACY_SECTION_IDS``.
    unavailable: list[str] = Field(default_factory=list)
    # The run-time limit the sandbox set for the task, in seconds, as its own
    # report says (Triage's task ``timeout``): the limit, not a measured
    # duration, and never the value this platform asked for. ``None`` where the
    # report says nothing.
    run_limit_seconds: int | None = None
    # What the reader read, where it reads less than the whole of what a
    # sandbox can give: ``"overview"`` for a Triage report read from its
    # overview alone (no behavioural task report was read), ``"tasks"`` for
    # one read with them. Empty where the reader reads one body. Held for the
    # run in hand (``reader_of``) and left out of a dump, so a stored or golden
    # report reads as it always did.
    read_from: str = Field(default="", exclude=True)
    # What of the sandbox's report its reader could not read, one record each
    # (``ArtefactFetchFailed.record``: ``artefact``, ``reason``,
    # ``statement``), in the platform's words: the run states each as a
    # degradation. Held for the run in hand and left out of a dump.
    unread: list[dict[str, str]] = Field(default_factory=list, exclude=True)
    # True when no sandbox ran at all and this report stands in for one. A real
    # run that observed nothing is not synthetic: its emptiness is a finding.
    synthetic: bool = Field(default=False)
    raw: dict[str, Any] = Field(default_factory=dict)
    _validate_raw = field_validator("raw", mode="wrap")(_dict_identity_or_validate)
    # Ruled in during the pre-flight scan, beyond the brief's own field list:
    # an agent hunting Linux persistence reads both of these directly
    # (``behavior.summary.{files,write_files,modified_files,wrote_files}`` and
    # the top-level ``file_writes``/``files_written`` arrays) and keep only
    # the string entries of each (its own ``isinstance(p, str)`` guard) — a
    # dict-shaped entry is not richer data, it is a shape the consumer already
    # discards, so both are coerced to ``list[str]`` here rather than filtered
    # to dicts only.
    summary: dict[str, list[str]] = Field(default_factory=dict)
    file_writes: list[str] = Field(default_factory=list)
    # The places a reader fills where its sandbox has them. ``process_tree``
    # is the process tree as the sandbox nests it (each node's ``children``);
    # ``resolved_apis`` the API names the sample resolved at run time;
    # ``extracted`` the configurations and payloads the sandbox extracted, a
    # list, or lists by name, as the sandbox groups them; ``procdumps`` the
    # process dumps; ``memory`` the regions of process memory the sandbox
    # recorded; ``ids_alerts`` the alerts an intrusion detection engine raised
    # on the run's traffic.
    # Rows as the sandbox published them, held by reference: never copied
    # or wrapped row by row.
    process_tree: list[Any] = Field(default_factory=list)
    resolved_apis: list[Any] = Field(default_factory=list)
    extracted: list[Any] | dict[str, Any] = Field(default_factory=list)
    procdumps: list[Any] = Field(default_factory=list)
    memory: list[Any] = Field(default_factory=list)
    ids_alerts: list[Any] = Field(default_factory=list)
    # Every block the reader read that has no place above, under the source's
    # own name and nested as the source nests it in the document's sections
    # (``schemas.sandbox_document``): kept, never dropped, and read by the
    # section tool and the whole-report slice. Held for the run in hand (the
    # document carries it) and left out of a dump.
    extras: dict[str, Any] = Field(default_factory=dict, exclude=True)
    # True for a report the mock sandbox read from a recorded fixture: an
    # observation of some earlier detonation, not of this run
    # (``pipeline.sandbox_status``).
    recorded_fixture: bool = False
    # What a signature's severity number means in this report: the scale the
    # report's format declares, set by the reader that read it. Held for the
    # run in hand and left out of a dump.
    signature_scale: SignatureScale | None = Field(default=None, exclude=True)
    # A reader that keeps its source's own arrangement (``schemas.
    # sandbox_document.decompose``): each place as the source published it, and
    # the order of the keys of each of the document's sections. ``None``: the
    # document is laid out from the fields above. Held for the run in hand and
    # left out of a dump.
    published: dict[str, Any] = Field(default_factory=dict, exclude=True)
    arrangement: dict[str, list[str]] | None = Field(default=None, exclude=True)

    @model_serializer(mode="wrap")
    def _dump(self, handler: SerializerFunctionWrapHandler) -> Any:
        return _without_empty(self, handler, _FILLED_ONLY)


# The fields a report dumps only where they hold something.
_FILLED_ONLY: tuple[str, ...] = (
    "process_tree",
    "resolved_apis",
    "extracted",
    "procdumps",
    "memory",
    "ids_alerts",
    "recorded_fixture",
)


class SandboxRun(BaseModel):
    """One sandbox job's outcome: the neutral report plus the job's own status.

    ``report`` has no safe empty value — a run without a report is not a run —
    so it is the one field with no default.
    """

    model_config = ConfigDict(extra="ignore")

    task_id: str
    sample_sha256: str = ""
    sample_name: str = ""
    status: str = "reported"
    report: SandboxReport
    # Same wrap-validator identity fix as SandboxReport.raw above, and for the
    # same reason: a sandbox provider's ``fetch()`` sets both
    # ``SandboxRun.raw`` and ``SandboxReport.raw`` to the very same
    # client-returned dict, and ``test_fetch_keeps_the_raw_report_by_identity``
    # depends on ``run.raw is <that dict>`` holding exactly as it does for the
    # report — a plain ``dict[str, Any]`` field does not hold that (confirmed
    # empirically: pydantic-core rebuilds the container even when every value
    # already validates), so this field needs the same protection.
    raw: dict[str, Any]
    _validate_raw = field_validator("raw", mode="wrap")(_dict_identity_or_validate)
    error: str = ""
    # Each raw part of the report as the provider read it, in reading order:
    # its name as the provider names it, and the SHA-256 and byte length of
    # its bytes (``loaders.sandbox_client.report_part``). Empty where the
    # provider read none or does not say. Held for the run in hand and left
    # out of a dump.
    report_parts: list[dict[str, Any]] = Field(default_factory=list, exclude=True)
    # What the report's parts state about the sandbox run, read by the provider
    # while it held them, with the format it read the report as and the other
    # parts it read beside it (``ReportReader.run_facts``). ``None`` where the
    # provider did not read them so; held for the run in hand and left out of
    # a dump.
    run_facts: dict[str, Any] | None = Field(default=None, exclude=True)


# The behaviour summary's lists the model holds, as the document names them
# (``schemas.sandbox_document.SUMMARY_KEYS``): the file, mutex, command and
# service lists an agent hunting persistence and host artefacts reads, and the
# read, write and delete lists beside them.
_SUMMARY_KEYS: tuple[str, ...] = _DOCUMENT_SUMMARY_KEYS

# Blocks a CAPE guest other than Windows publishes, and the namespaced channel
# each one lands in. ``behavior.processes`` is shared across every guest and
# already has a field of its own, so it is not repeated here. A block CAPE did
# not emit produces no channel at all — an absent channel and an empty one say
# different things, and only one of them means the sandbox looked.
_CAPE_CHANNEL_SOURCES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("linux.strace", ("strace",)),
    ("linux.syscalls", ("syscalls",)),
    ("linux.systemd", ("systemd",)),
    ("android.permissions", ("permissions",)),
    ("android.receivers", ("receivers",)),
    ("android.services", ("services",)),
    ("android.activities", ("activities",)),
    ("macos.launchd", ("launchd",)),
)


def _channel_rows(value: Any) -> list[dict[str, Any]]:
    """One channel's rows, with a bare string wrapped so every row is a mapping."""
    if isinstance(value, dict):
        return [{"name": str(k), "value": v} for k, v in value.items()]
    if not isinstance(value, list):
        return []
    rows: list[dict[str, Any]] = []
    for entry in value:
        if isinstance(entry, dict):
            rows.append(entry)
        elif entry not in (None, ""):
            rows.append({"value": entry})
    return rows


def _cape_channels(
    raw: dict[str, Any], behavior: dict[str, Any]
) -> dict[str, list[dict[str, Any]]]:
    """The non-Windows blocks a CAPE report carries, namespaced by platform.

    CAPE's Linux and Android packages publish beside the shared
    ``behavior.processes`` rather than instead of it, and nothing downstream
    could see any of it. Each block is looked for at the top level and under
    ``behavior``, since CAPE places them in both depending on the package.
    """
    channels: dict[str, list[dict[str, Any]]] = {}
    for channel, keys in _CAPE_CHANNEL_SOURCES:
        for key in keys:
            rows = _channel_rows(raw.get(key))
            if not rows:
                rows = _channel_rows(behavior.get(key))
            if rows:
                channels[channel] = rows
                break
    # Anything the operator's own sandbox already namespaced is taken as-is.
    declared = raw.get("channels")
    if isinstance(declared, dict):
        for name, value in declared.items():
            rows = _channel_rows(value)
            if rows:
                channels[str(name)] = rows
    return channels


# The section ids a report's ``unavailable`` list names, as the sandbox
# sections read them (``analysis.sandbox_sections.SECTION_PREFIXES``), and the
# words an earlier report or a sandbox's own list used for two of them.
SECTION_IDS: tuple[str, ...] = ("api_calls", "apistats", "events", "registry", "screenshots")
LEGACY_SECTION_IDS: dict[str, str] = {"calls": "api_calls", "generic_events": "events"}


def section_id(name: Any) -> str:
    """A section named in an ``unavailable`` list, as the platform's own id.

    The id itself, lower-cased; a word an earlier report used for one
    (``calls``, ``generic_events``) is read as the id it meant.
    """
    word = str(name or "").strip().lower()
    return LEGACY_SECTION_IDS.get(word, word)


# The list fields of the model a normaliser may fill, as one vocabulary: what
# each reader below declares it can fill, and what the sandbox sections read
# (``analysis.sandbox_sections``) to tell a list the reader never fills, which
# says nothing, from one the sandbox left empty, which is a finding.
REPORT_LIST_FIELDS: tuple[str, ...] = (
    "processes",
    "processes.calls",
    "apistats",
    "generic_events",
    "signatures",
    "network.dns",
    "network.http",
    "network.tcp",
    "network.udp",
    "network.hosts",
    "network.domains",
    "network.tls",
    "network.icmp",
    "dropped_files",
    "registry",
    "channels",
    "screenshots",
    *(f"summary.{key}" for key in _SUMMARY_KEYS),
    "file_writes",
    "process_tree",
    "resolved_apis",
    "extracted",
    "procdumps",
    "memory",
    "ids_alerts",
)

# How a row of one network list states what another list would hold, whichever
# sandbox wrote it: by a protocol it names, by a TLS fact it carries, by its
# peer's address, or by the host name it was made to. Read from the row and
# from the source's own fields beside it (``extra``). A service name is no
# protocol a row states: it is often the port's label alone.
_PROTOCOL_FIELDS = ("protocols", "protocol", "app_proto", "app_protocol", "proto")
_VERSION = r"v?\d+(?:\.\d+)*"
_PROTOCOL_WORDS: dict[str, re.Pattern[str]] = {
    kind: re.compile(rf"(?:{words})(?:{_VERSION})?")
    for kind, words in {
        "dns": "dns",
        "http": "https?",
        "tcp": "tcp",
        "udp": "udp",
        "tls": "tls|ssl|https",
        "icmp": "icmp",
    }.items()
}
# A DNS row's name is read by its one reader (``dns_row_name``); on any other
# row a plain ``name`` may be a file's or a service's, a ``request`` or a
# ``query`` a path's or a URL's, and says nothing.
_NAMED_HOST_FIELDS = (
    *(key for key in DNS_NAME_KEYS if key != "name" and key != "request" and key != "query"),
    "host",
    "sni",
    "tls_sni",
    "server_name",
)
_STATING_FIELDS: dict[str, tuple[str, ...]] = {
    "tls": ("tls_sni", "tls_ja3", "tls_ja3s", "sni", "ja3", "ja3s"),
    "hosts": ("dst", "dst_ip", "ip", "address"),
    "domains": _NAMED_HOST_FIELDS,
}


def _names_a_host(text: str) -> bool:
    """Whether ``text`` is a host's name: dotted, one word, and no address or URL."""
    last = text.rstrip(".").rpartition(".")
    return bool(last[0]) and any(ch.isalpha() for ch in last[2]) and not re.search(r"[\s/:]", text)


def _names_an_address(text: str) -> bool:
    """Whether ``text`` is an IP address, with or without a port."""
    try:
        ipaddress.ip_address(_split_host_port(text)[0])
    except ValueError:
        return False
    return True


# What a stated field's text must hold to state its kind: a TLS fact at least a
# letter or a digit, as a mark of an empty value has neither.
_STATED_BY: dict[str, Callable[[str], bool]] = {
    "tls": lambda text: any(ch.isalnum() for ch in text),
    "hosts": _names_an_address,
    "domains": _names_a_host,
}


def _protocols_named(text: str) -> list[str]:
    """The protocol words ``text`` names, lower-cased.

    Between commas, semicolons and slashes, each part counts only where every
    word of it is a protocol or a version (``TLS 1.3``), so one that says
    something about a protocol (``not tls``) names none. A remark in brackets
    after it (``TLS 1.2 (0x0303)``) is not read.
    """
    named: list[str] = []
    for part in re.split(r"[,;/]", re.sub(r"\([^()]*\)", " ", text.lower())):
        words = [word for word in part.split() if not re.fullmatch(_VERSION, word)]
        if all(any(one.fullmatch(word) for one in _PROTOCOL_WORDS.values()) for word in words):
            named += words
    return named


def _states(kind: str, row: Any, listed: str) -> bool:
    """Whether one row of the network list ``listed`` states content of the list ``kind``."""
    if not isinstance(row, Mapping):
        return False
    if kind == "domains" and listed == "dns":
        return _names_a_host(dns_row_name(row))
    extra = row.get("extra")
    held = [row, extra] if isinstance(extra, Mapping) else [row]
    for value in (fields.get(name) for fields in held for name in _STATING_FIELDS.get(kind, ())):
        text = value.strip() if isinstance(value, str) else ""
        if text and _STATED_BY[kind](text):
            return True
    protocol = _PROTOCOL_WORDS.get(kind)
    if protocol is None:
        return False
    named = [fields.get(name) for fields in held for name in _PROTOCOL_FIELDS]
    said = [one for value in named for one in (value if isinstance(value, list) else [value])]
    return any(
        protocol.fullmatch(word)
        for one in said
        if isinstance(one, str)
        for word in _protocols_named(one)
    )


def network_rows_stating(kind: str, lists: Mapping[str, Sequence[Any]]) -> dict[str, int]:
    """How many rows of each of ``lists`` state what a list ``kind`` would hold.

    ``lists`` are the network lists a report has, by kind. A report without a
    list for a kind may state it all the same on its other rows, and only a
    kind none of them states is not known. A port states nothing: only what a
    row says of itself is read.
    """
    counted = {
        name: sum(_states(kind, row, name) for row in rows)
        for name, rows in lists.items()
        if name != kind
    }
    return {name: count for name, count in counted.items() if count}


# What :func:`cape_report_to_sandbox_report` can fill: every list field, each
# read from the report's own block of that name.
CAPE_NORMALISER_FILLS: frozenset[str] = frozenset(REPORT_LIST_FIELDS)


def report_fills(report: SandboxReport) -> frozenset[str]:
    """The list fields of ``report`` that hold at least one row."""
    from malspark.schemas.sandbox_document import dns_requests_have_place

    network = report.network
    # The structural requests fill ``network.dns`` only where the document can
    # hold their rows.
    requests = network.dns_requests if dns_requests_have_place(report) else ()
    held: dict[str, Any] = {
        "processes": report.processes,
        "processes.calls": any(p.calls for p in report.processes),
        "apistats": report.apistats,
        "generic_events": report.generic_events,
        "signatures": report.signatures,
        "dropped_files": report.dropped_files,
        "registry": report.registry,
        "channels": report.channels,
        "screenshots": report.screenshots,
        "file_writes": report.file_writes,
        **{
            f"network.{kind}": getattr(network, kind)
            for kind in ("dns", "http", "tcp", "udp", "hosts", "domains", "tls", "icmp")
        },
        "network.dns": network.dns or requests,
        **{f"summary.{key}": report.summary.get(key) for key in _SUMMARY_KEYS},
        "process_tree": report.process_tree,
        "resolved_apis": report.resolved_apis,
        "extracted": report.extracted,
        "procdumps": report.procdumps,
        "memory": report.memory,
        "ids_alerts": report.ids_alerts,
    }
    return frozenset(name for name, value in held.items() if value)


@dataclass(frozen=True)
class Reading:
    """What one reader can fill, and how its report reaches the sections."""

    fills: frozenset[str]
    # How the reader read less than the whole of what its sandbox can give,
    # as the clause a section's ``no:`` sentence says it in (``read from its
    # overview alone``); empty where it read everything.
    partial: str = ""
    # Laid out from the form's own fields (``schemas.sandbox_document``), where
    # a pid or parent of 0 is the form's "not stated", rather than as the
    # source published its rows.
    rendered: bool = True
    # The fields of a dropped file's row that hold the file's path in the
    # guest, as the reader's source declares them; empty where the source
    # names no such field (a field of the same name may hold a path on the
    # sandbox's own host, which is never shown).
    guest_path_fields: tuple[str, ...] = ()
    # The fields of a dropped file's row that state its size in bytes, as the
    # reader's source declares them, the first one a row states read; empty
    # where the source names no field of its own, and ``size`` is read
    # (:data:`DROPPED_SIZE_FIELDS`).
    dropped_size_fields: tuple[str, ...] = ()
    # The fields of a dropped file's row that hold the guest's pid of the
    # process that wrote it, where the source names the writer by an id of its
    # process list beside it; empty where the source names no such field.
    dropped_guest_pid_fields: tuple[str, ...] = ()
    # The fields of a dropped file's row that hold the id the report's process
    # list gives the process that wrote it; empty where the source names no
    # such field of its own, and the generic fields are read
    # (:data:`DROPPED_WRITER_FIELDS`).
    dropped_writer_fields: tuple[str, ...] = ()
    # The field and value a row of the dropped files' list states where it is
    # a dumped memory region and no file, as the reader's source writes it;
    # empty where the source's list holds files alone or its rows are not
    # declared, and a row is a region only where it plainly is one
    # (:func:`is_memory_region`).
    dropped_region_marks: tuple[tuple[str, str], ...] = ()
    # Where a signature row states its indicators, as the reader's source
    # declares them (``schemas.signature_indicators``); ``None`` where the
    # source states none.
    signature_indicators: IndicatorFields | None = None
    # The fields of a request record that state the User-Agent header it
    # carried, where the reader's source names it otherwise; read before the
    # generic name (:data:`REQUEST_USER_AGENT_FIELDS`).
    request_user_agent_fields: tuple[str, ...] = ()


# What a report read by a reader that keeps its source's arrangement reached
# its readers as (``reader_of``): as its source published it, or laid out from
# the form's fields, when the report was built without a source.
READ_FROM_RAW = "raw"
READ_FROM_MODEL = "model"
# What the Triage reader read (``SandboxReport.read_from``).
READ_FROM_OVERVIEW = "overview"
READ_FROM_TASKS = "tasks"


def reader_of(report: SandboxReport) -> tuple[str, str, str]:
    """``(provider, source_format, read_from)`` of the reader behind ``report``.

    ``read_from`` is the report's own where its reader set it; for a reader
    that keeps its source's arrangement, whether the report reaches its
    readers as its source published it (``raw``) or laid out from the form
    (``model``, a report built with no source).
    """
    read_from = report.read_from
    if not read_from:
        if keeps_its_source(report):
            read_from = READ_FROM_RAW
        else:
            from malspark.providers.sandbox.readers import report_reader

            reader = report_reader(report.source_format)
            if reader is not None and reader.keeps_source_arrangement:
                read_from = READ_FROM_MODEL
    return report.provider, report.source_format, read_from


def keeps_its_source(report: SandboxReport) -> bool:
    """Whether ``report``'s document is its source's own arrangement: a source with any block."""
    return bool(report.arrangement and report.arrangement.get(""))


def normaliser_reading(
    source_format: str, provider: str = "", read_from: str = ""
) -> Reading | None:
    """What the registered reader ``source_format`` names can fill, or ``None`` when unknown.

    Each reader declares it (``ReportReader.reading``), by what it read
    (``read_from``) and, where that is not said, by the provider.
    """
    from malspark.providers.sandbox.readers import report_reader

    reader = report_reader(str(source_format or "").strip().lower())
    if reader is None:
        return None
    return reader.reading(str(read_from or "").strip().lower(), str(provider or "").strip().lower())


def reading_of_run(normalised_by: Sequence[str] | None) -> Reading | None:
    """What the reader a run states declares its reports hold, or ``None`` when unknown.

    ``normalised_by`` is ``(provider, source_format[, read_from])`` as the
    job's record holds it (``DetonationRecord.normalised_by``, the
    container's ``sandbox_normalised``).
    """
    if not isinstance(normalised_by, (list, tuple)) or len(normalised_by) not in (2, 3):
        return None
    provider, source_format, *rest = (str(part or "").strip() for part in normalised_by)
    return normaliser_reading(source_format, provider, rest[0] if rest else "")


def declared_process_id_fields() -> tuple[str, ...]:
    """The fields registered readers declare their sources name a process under by its list's id.

    A flow's or a request's process (``traffic_process_fields``) and a
    signature indicator's (``IndicatorFields.process``), each once, in the
    readers' order: the words a statement may write before a process's number.
    """
    from malspark.providers.sandbox.readers import report_reader, report_reader_ids

    out: dict[str, None] = {}
    for reader_id in report_reader_ids():
        reader = report_reader(reader_id)
        indicators = getattr(reader, "signature_indicators", None)
        out.update(dict.fromkeys(getattr(reader, "traffic_process_fields", ()) or ()))
        out.update(dict.fromkeys(getattr(indicators, "process", ()) or ()))
    return tuple(name for name in out if name)


# The words a CAPE report gives four of its blocks, and the document's word
# for each (``schemas.sandbox_document.PLACES``): the CAPE reader's
# declaration, read by its reader and nowhere else.
CAPE_RENAMES: dict[str, str] = {
    "CAPE": "extracted",
    "procdump": "procdumps",
    "procmemory": "memory",
    "suricata": "ids",
}


# The words a document laid out before the parts' words were declared used for
# the four renamed blocks: every such document was CAPE's shape, whichever
# sandbox produced it, so a part missing under the document's word is read
# under the word it had then (:func:`stored_place`).
STORED_DOCUMENT_WORDS: dict[str, str] = {new: old for old, new in CAPE_RENAMES.items()}


def stored_place(document: Any, name: str, default: Any = None) -> Any:
    """The part ``name`` of ``document``, read under its earlier word where the new one is absent.

    A document checkpointed before the parts were renamed is read as what it
    holds rather than stated as holding nothing.
    """
    from malspark.schemas.sandbox_document import PLACES, place

    found = place(document, name, _ABSENT)
    if found is not _ABSENT:
        return found
    path = PLACES[name]
    earlier = STORED_DOCUMENT_WORDS.get(path[0])
    if earlier is None or not isinstance(document, Mapping) or path[0] in document:
        return default
    node: Any = document.get(earlier, _ABSENT)
    for key in path[1:]:
        if not isinstance(node, Mapping) or key not in node:
            return default
        node = node[key]
    return default if node is _ABSENT else node


_ABSENT = object()


def _block(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _extracted(value: Any) -> list[Any] | dict[str, Any]:
    if isinstance(value, dict):
        return value
    return list(value) if isinstance(value, list) else []


def _traffic_process_stated(
    rows: list[dict[str, Any]], fields: tuple[str, ...]
) -> list[dict[str, Any]]:
    """``rows``, each naming its process under one of ``fields`` given :data:`TRAFFIC_PROCESS_KEY`.

    In place: the rows are the report's own, which the document holds by
    reference. A row naming none, or under a value that cannot be an id, is
    left as it is.
    """
    for row in rows if fields else []:
        procid = next((pid for field in fields if (pid := pid_of(row.get(field)))), "")
        if procid:
            row[TRAFFIC_PROCESS_KEY] = procid
    return rows


def cape_report_to_sandbox_report(
    raw: dict[str, Any],
    *,
    provider: str,
    source_format: str,
    task_id: str = "",
    keep_arrangement: bool = True,
    renames: Mapping[str, str] | None = None,
    traffic_process_fields: tuple[str, ...] = (),
) -> SandboxReport:
    """Read a CAPE/Cuckoo-shaped report into the neutral form.

    ``traffic_process_fields`` are the fields a flow's or an HTTP request's
    row names its process under, as the reader declares them: the first one
    holding an id is written beside them under :data:`TRAFFIC_PROCESS_KEY`,
    on the row itself, which the document keeps by reference.

    ``source_format`` is the id of the registered reader that read it, which
    the report records (``SandboxReport.source_format``); never assumed.

    Every place the form names is filled from the report's own block of that
    name. With ``keep_arrangement`` (the CAPE, Cuckoo and mock readers) the
    report also keeps its source's arrangement: each place as the report
    published it, every block with no place under its own name, and the order
    of both (``schemas.sandbox_document.decompose``), so the document laid out
    from the form is the report itself, its four renamed blocks
    (:data:`CAPE_RENAMES`) under the document's words. The original dict is
    carried whole in ``raw``.
    """
    behavior_field, net_field, target_field = (
        raw.get("behavior"),
        raw.get("network"),
        raw.get("target"),
    )
    behavior = behavior_field if isinstance(behavior_field, dict) else {}
    net = net_field if isinstance(net_field, dict) else {}
    target = target_field if isinstance(target_field, dict) else {}
    file_block_field = target.get("file")
    file_block = file_block_field if isinstance(file_block_field, dict) else {}
    summary_field = behavior.get("summary")
    summary_raw = summary_field if isinstance(summary_field, dict) else {}
    cti_field = raw.get("cti")

    processes = [
        SandboxProcess(
            pid=_int(stated_id(p)),
            ppid=_int(stated_id(p, PROCESS_PARENT_KEYS)),
            name=str(p.get("process_name") or p.get("name") or ""),
            command_line=str(p.get("command_line") or p.get("cmd") or ""),
            first_seen=str(p.get("first_seen") or ""),
            calls=[c for c in _list(p.get("calls")) if isinstance(c, dict)],
        )
        for p in _list(behavior.get("processes"))
        if isinstance(p, dict)
    ]
    signatures = [
        SandboxSignatureRow(
            name=str(s.get("name") or ""),
            description=str(s.get("description") or s.get("name") or ""),
            severity=_int(s.get("severity") or s.get("score")),
            marks=list(_list(s.get("marks"))),
            ttp_tags=_as_str_list(s.get("ttp_tags") or s.get("attck_id")),
        )
        for s in _list(raw.get("signatures"))
        if isinstance(s, dict)
    ]
    published: dict[str, Any] = {}
    extras: dict[str, Any] = {}
    arrangement: dict[str, list[str]] | None = None
    if keep_arrangement:
        words = CAPE_RENAMES if renames is None else renames
        published, extras, arrangement = kept_source(raw, words)
    return SandboxReport(
        provider=provider,
        source_format=source_format,
        task_id=str(task_id or _block(raw.get("info")).get("id") or ""),
        target=SandboxTarget(
            # CAPE nests the hashes under target.file.*; a handful of other
            # builds (and the neutral providers upstream of this one) put them
            # directly on target. Both are checked so neither shape loses data.
            sha256=str(target.get("sha256") or file_block.get("sha256") or ""),
            md5=str(target.get("md5") or file_block.get("md5") or ""),
            name=str(target.get("name") or file_block.get("name") or ""),
            file_type=str(file_block.get("type") or ""),
            mime_type=str(file_block.get("type") or ""),
            size=_int(file_block.get("size")),
            sha1=str(target.get("sha1") or file_block.get("sha1") or ""),
            sha512=str(target.get("sha512") or file_block.get("sha512") or ""),
            ssdeep=str(target.get("ssdeep") or file_block.get("ssdeep") or ""),
        ),
        processes=processes,
        apistats={
            str(pid): {str(api): _int(n) for api, n in (stats or {}).items()}
            for pid, stats in _block(behavior.get("apistats")).items()
            if isinstance(stats, dict)
        },
        generic_events=[g for g in _list(behavior.get("generic")) if isinstance(g, dict)],
        signatures=signatures,
        network=SandboxNetwork(
            dns=_rows(net.get("dns")),
            http=_traffic_process_stated(_rows(net.get("http")), traffic_process_fields),
            tcp=_traffic_process_stated(_rows(net.get("tcp")), traffic_process_fields),
            udp=_traffic_process_stated(_rows(net.get("udp")), traffic_process_fields),
            hosts=_rows(net.get("hosts")),
            domains=[d for d in _list(net.get("domains")) if isinstance(d, str | dict)],
            tls=_rows(net.get("tls")),
            icmp=_rows(net.get("icmp")),
            pcap_local_path=_text_or_none(net.get("pcap_local_path")),
        ),
        dropped_files=_rows(raw.get("dropped")),
        registry=_as_str_list(summary_raw.get("keys")),
        channels=_cape_channels(raw, behavior),
        screenshots=_rows(raw.get("screenshots")),
        cti=cti_field if isinstance(cti_field, dict) else {},
        unavailable=[],
        synthetic=bool(raw.get("synthetic")),
        raw=raw,
        summary={key: _as_str_list(summary_raw.get(key)) for key in _SUMMARY_KEYS},
        file_writes=_as_str_list(raw.get("file_writes") or raw.get("files_written")),
        process_tree=_rows(behavior.get("processtree")),
        resolved_apis=_as_str_list(summary_raw.get("resolved_apis")),
        extracted=_extracted(raw.get("CAPE")),
        procdumps=_rows(raw.get("procdump")),
        memory=_rows(raw.get("procmemory")),
        ids_alerts=_rows(_block(raw.get("suricata")).get("alerts")),
        extras=extras,
        published=published,
        arrangement=arrangement,
    )


def _split_host_port(value: str) -> tuple[str, int | None]:
    """Split Triage's combined ``"host:port"`` flow endpoint.

    Triage's dynamic-report flows carry the destination as one string rather
    than separate host/port fields (confirmed against the "Dynamic Report"
    docs page on 2026-09-04). A value with no trailing ``:<digits>`` is kept
    whole as the host, port ``None`` — this also covers a bare IPv6 address,
    which is never mistaken for a port suffix (its last group can be all
    digits: ``2001:db8::1``). An IPv6 address Triage writes with brackets
    (``[2001:db8::1]:443``) is returned without them, as every other source
    states one.
    """
    if value.count(":") > 1 and not value.startswith("["):
        # Several colons without brackets: a bare IPv6 address, whose last
        # group is not a port (``2001:db8::1``), or no host at all.
        return value, None
    host, sep, port_str = value.rpartition(":")
    if sep and port_str.isdigit():
        with suppress(ValueError):  # digits that write no number ("²"): no port
            return _unbracketed(host), int(port_str)
    return _unbracketed(value), None


def _unbracketed(host: str) -> str:
    """``host`` without the brackets that set an IPv6 address apart from its port."""
    if len(host) > 2 and host.startswith("[") and host.endswith("]"):
        return host[1:-1]
    return host


# The key a flow's row, a process's, a signature's, a signature indicator's
# process and a dropped-files row state their attribution under: ``True`` when
# the process (for a flow, the one that made it; for a dropped file, its
# writer; for a memory region, the one it was dumped from) is the sample's or
# one it started, ``False`` when the report lists that process and it is
# neither, and absent when the report does not say. A platform fact, so it is
# right or it is not there.
SAMPLE_TREE_KEY = "sample_process_tree"
# The key a process row the platform writes holds its command line under.
COMMAND_LINE_KEY = "command_line"
# The image of the process outside the sample's tree that made a flow, on
# the flow's row: which process reached the address, as the report names it.
FLOW_PROCESS_KEY = "process"
# Beside a flow's ``procid``: the report names the process that made the flow
# and does not list it among the task's processes (a guest service the
# sandbox does not follow), so the traffic is not the sample's. Set only where
# the task lists processes at all.
PROCESS_UNLISTED_KEY = "process_not_listed"
# On a flow's or a request's row: the id the report's process list gives the
# process that made it, in one text form (``pid_of``), as the row's reader
# read it under the field its format states it under
# (``ReportReader.traffic_process_fields``). The one key the launcher's
# reading and the publish rule read a row's process by; a row naming no
# process, or one under a value that cannot be an id, carries none.
TRAFFIC_PROCESS_KEY = "platform_process"
# The field a flow's row stored before rows carried that key named its process
# by: a stored row holding only this field is named by it in published text.
STORED_TRAFFIC_PROCESS_FIELD = "procid"
# On a request riding on a flow id several flows of its task share: each
# flow's process facts, the request being the sample's when any of them is
# (``ledger_projection.traffic_makers``). Where they all agree, the request
# carries their facts on itself instead.
TRAFFIC_FLOWS_KEY = "platform_flows"
# How many of those flows of each answer a request carries (the sample's, one
# naming no process or no lineage, and each other lineage's), in the manner of
# the names an address lends a name (``ledger_projection``): a hostile report's
# many flows and requests on one id cost their sum, never their product. Every
# answer the id's flows give is carried, so the request is decided as with all
# of them; beside the flows, how many of each answer were left out.
TRAFFIC_FLOWS_NAMED = 16
TRAFFIC_FLOWS_LEFT_OUT_KEY = "platform_flows_left_out"
# Beside those: the launcher's reading met flows left out, which it cannot
# read again, of an answer it may change (:data:`TRAFFIC_FLOWS_SETTLED_ANSWERS`
# names the ones it never does); the request then also answers as one naming
# no process.
TRAFFIC_FLOWS_UNSETTLED_KEY = "platform_flows_unsettled"


def flow_image(name: Any) -> str:
    """A listed process's image as published text names it: the last part of its path, as written.

    One name for a process on every row that names it, a network row's
    (``FLOW_PROCESS_KEY``) and a host row's whose writer's lineage is disputed.
    """
    return re.split(r"[\\/]", str(name or "").strip().strip('"'))[-1]


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path.strip().strip('"').strip("'"))[-1].lower()


# A command line's word: a span in double quotes whole, else a run between
# spaces and commas.
_COMMAND_WORD_RE = re.compile(r'"[^"]*"|[^\s,"]+')
# A path that names a file: its last component a name and an extension.
FILE_NAME_END_RE = re.compile(r"[^\\/.]\.[A-Za-z][A-Za-z0-9]{0,3}$")


def command_line_paths(command_line: Any) -> list[str]:
    """Each path a command line may name, in order, without its quotes.

    Its first word and every comma- or space-separated one after it
    (``rundll32.exe <dll>,#1`` runs the DLL); a path in double quotes is one
    word, spaces and all (``"C:\\Program Files\\x.exe" /s``).
    """
    out = []
    for token in _COMMAND_WORD_RE.findall(str(command_line or "")):
        cleaned = token.strip().strip('"').strip("'")
        if cleaned:
            out.append(cleaned)
    return out


def _named_files(proc: dict[str, Any]) -> set[str]:
    """The file names a process record runs: its image, and each path its command line names.

    Whole file names, never slices: a command line's first word and every
    comma- or space-separated path in it (``rundll32.exe <dll>,#1`` runs the
    DLL), a path in double quotes with its spaces too
    (:func:`command_line_paths`), each cut to its file name.
    """
    names = {_basename(str(proc.get("image") or ""))}
    names.update(_basename(word) for word in command_line_paths(proc.get("cmd")))
    for token in re.split(r"[\s,]+", str(proc.get("cmd") or "")):
        cleaned = token.strip().strip('"').strip("'")
        if cleaned:
            names.add(_basename(cleaned))
    return {name for name in names if name}


def _is_the_sample(proc: dict[str, Any], sample: dict[str, Any]) -> bool:
    """Whether a process record runs the submitted file.

    A file name the process runs equals the name the sample was submitted
    under, or is the sample's digest with an extension (a sandbox names the
    staged copy by its hash). An equal name, never a contained one: a guest's
    ``MicrosoftEdgeUpdate.exe`` is not a sample submitted as ``update.exe``.
    """
    target = _basename(str(sample.get("target") or ""))
    digest = str(sample.get("sha256") or "").strip().lower()
    for name in _named_files(proc):
        if target and name == target:
            return True
        if digest and name.rsplit(".", 1)[0] == digest:
            return True
    return False


def runs_the_submitted_file(image: str, command_line: str, file_name: str, sha256: str) -> bool:
    """The file lineage fact for one process of any sandbox: it runs the submitted file.

    The test the flows' attribution reads (:func:`_is_the_sample`), over a
    process's image and command line and the name and digest the sample was
    submitted under.
    """
    return _is_the_sample(
        {"image": image, "cmd": command_line}, {"target": file_name, "sha256": sha256}
    )


@dataclass(frozen=True)
class SampleTree:
    """The sample's process tree among a listing's processes (:func:`sample_process_tree`).

    ``pids`` and ``names`` (lower case) of its processes; ``unsettled`` the
    pids whose attribution the listing does not settle: one more than one
    listed process carries with lineages that differ, and one of a process
    whose parent chain stops at such a pid. A record naming an
    unsettled pid is unattributed. ``reached`` is every pid a listed process
    of the tree carries, a pid another listed process also carries outside it
    included: a process read by its place in the listing, not a record read
    by its pid. ``disputed`` holds ``(pid, name)`` for each process that is
    known and whose lineage is not; :func:`sample_process_tree` names none.
    """

    pids: frozenset[str]
    names: frozenset[str]
    unsettled: frozenset[str]
    reached: frozenset[str] = frozenset()
    disputed: frozenset[tuple[str, str]] = frozenset()


def _node_field(node: Any, name: str) -> Any:
    return node.get(name) if isinstance(node, Mapping) else getattr(node, name, None)


def pid_text(value: Any) -> str:
    """A pid as a listing's records are matched by: its text, never ``0``, ``None`` or a bool."""
    text = "" if value is None or isinstance(value, bool) else str(value).strip()
    return "" if text in ("0", "None") else text


@dataclass(frozen=True)
class _Placed:
    """The listed processes, in listing order, and which of them are the sample's."""

    nodes: list[tuple[Any, str, str]]  # (the node, its pid text, its name)
    tree: set[int]
    # The processes that record a lineage of their own: a parent pid, or a
    # place under another listed process.
    linked: set[int]
    # The processes that run the submitted file, the processes whose parent
    # chain reaches one of them, and each process's parent (its index, ``None``
    # for none): what the facts above are read from.
    runs: frozenset[int] = frozenset()
    by_file: frozenset[int] = frozenset()
    parents: tuple[int | None, ...] = ()
    # The processes outside the tree whose parent chain stops at a pid several
    # listed processes carry, one of them of the tree, and those of a listing
    # that knows the sample by a copy alone: the sample's or not, the listing
    # does not say.
    unsure: frozenset[int] = frozenset()


def _placed(roots: list[Any], file_name: str, sha256: str, whole: bool = False) -> _Placed:
    """Each listed process placed by the sample's lineage rule (:func:`sample_process_tree`).

    ``whole``: the rows that state a process is the sample's name the submitted
    file's own process, so a row that states nothing is another's. Where they
    do not, and no process runs the file by its name or digest, such a row was
    left open: the sample is known there by a copy of it alone.
    """
    # (node, pid, parent pid, index of the process it is listed under, name,
    #  runs the submitted file, what the row states of its place)
    nodes: list[tuple[Any, str, str, int | None, str, bool, Any]] = []
    stack: list[tuple[Any, int | None]] = [(node, None) for node in reversed(roots)]
    while stack:
        node, container = stack.pop()
        pid = pid_text(_node_field(node, "pid"))
        name = str(_node_field(node, "name") or "")
        runs = bool(file_name or sha256) and runs_the_submitted_file(
            name, str(_node_field(node, "command_line") or ""), file_name, sha256
        )
        parent = pid_text(_node_field(node, "ppid")) or (
            nodes[container][1] if container is not None else ""
        )
        index = len(nodes)
        nodes.append((node, pid, parent, container, name, runs, _node_field(node, SAMPLE_TREE_KEY)))
        stack.extend(
            (child, index) for child in reversed(list(_node_field(node, "children") or []))
        )
    by_pid: dict[str, list[int]] = {}
    for index, row in enumerate(nodes):
        if row[1]:
            by_pid.setdefault(row[1], []).append(index)

    def _parent_of(index: int) -> int | None:
        _node, _pid, parent, container, *_rest = nodes[index]
        if parent:
            parents = by_pid.get(parent) or []
            return parents[0] if len(parents) == 1 else None
        # No parent pid recorded, under a process that records none either:
        # the place in the listing is the only link there is.
        return container

    def _reach(seeds: set[int]) -> set[int]:
        # Each process settled once: a chain is walked to the first settled
        # process, and every process on it takes that answer.
        settled: dict[int, bool] = {}
        for start in range(len(nodes)):
            chain: list[int] = []
            on_chain: set[int] = set()
            current: int | None = start
            reaches = False
            while current is not None:
                if current in settled:
                    reaches = settled[current]
                    break
                if current in seeds:
                    reaches = settled[current] = True
                    break
                if current in on_chain:
                    break
                on_chain.add(current)
                chain.append(current)
                current = _parent_of(current)
            for one in chain:
                settled[one] = reaches
        return {index for index, reaches in settled.items() if reaches}

    by_file = _reach({i for i, row in enumerate(nodes) if row[5]})
    # What the rows state was read from the whole report, the target of the
    # task included, so it stands before the listing's own reading.
    stated = _reach({i for i, row in enumerate(nodes) if row[6] is True})
    said_outside = {i for i, row in enumerate(nodes) if row[6] is False}
    tree = (stated or by_file) - said_outside
    reused = {pid for pid, held in by_pid.items() if len(held) > 1 and tree.intersection(held)}
    unsure = _reach({i for i, row in enumerate(nodes) if row[2] in reused}) if reused else set()
    if stated and not (by_file or whole):
        unsure |= {i for i, row in enumerate(nodes) if row[6] is None}
    return _Placed(
        nodes=[(row[0], row[1], row[4]) for row in nodes],
        tree=tree,
        linked={i for i, row in enumerate(nodes) if row[2] or row[3] is not None},
        runs=frozenset(i for i, row in enumerate(nodes) if row[5]),
        by_file=frozenset(by_file),
        parents=tuple(_parent_of(i) for i in range(len(nodes))),
        unsure=frozenset(unsure - tree - said_outside),
    )


def sample_process_tree(
    roots: list[Any], file_name: str = "", sha256: str = "", *, whole: bool = False
) -> SampleTree:
    """The sample's process tree among the listed processes, read from the submitted file.

    The processes that run the submitted file (its name or its digest,
    :func:`runs_the_submitted_file`) and every listed process whose parent
    chain reaches one. A row that states where its process is
    (:data:`SAMPLE_TREE_KEY`, read from the whole report by its reader) is
    placed by that statement. A sandbox's own flag on a process is no lineage
    and is not read. Any other listed process is not the sample's, nor is
    anything under it, whatever the listing calls a root; where no process
    runs the file, nothing is stated of any. Where the rows know the sample by
    a copy of it alone (no process runs the file by its name or digest, and
    not ``whole``, :func:`_placed`), a process they state nothing of is
    unsettled: the sample's own may be among them.
    A parent pid more than one listed process carries is no link: the chain
    stops there, and where one of them is of the tree the process is unsettled,
    neither the sample's nor another's. A process that records no parent pid, listed under one that
    records no pid either, descends from that one by its place in the listing.
    One rule for every surface that attributes a process: the export's host
    values and the report's table of the commands the sample started.
    """
    placed = _placed(roots, file_name, sha256, whole)
    nodes, tree = placed.nodes, placed.tree
    by_pid: dict[str, list[int]] = {}
    for index, (_node, pid, _name) in enumerate(nodes):
        if pid:
            by_pid.setdefault(pid, []).append(index)
    unsettled = {pid for pid, listed in by_pid.items() if len({i in tree for i in listed}) > 1}
    unsettled |= {nodes[i][1] for i in placed.unsure if nodes[i][1]}
    return SampleTree(
        pids=frozenset(nodes[i][1] for i in tree if nodes[i][1]) - unsettled,
        names=frozenset(n for n in (nodes[i][2].strip().lower() for i in tree) if n),
        unsettled=frozenset(unsettled),
        reached=frozenset(nodes[i][1] for i in tree if nodes[i][1]),
    )


# Where a record's writer is, against the sample's trees (:meth:`ProcessTrees.place`).
WRITER_IN_TREE = "tree"
WRITER_OUTSIDE = "outside"
WRITER_UNSETTLED = "unsettled"
WRITER_DISPUTED = "disputed"
WRITER_UNLISTED = "unlisted"


@dataclass(frozen=True)
class ProcessTrees:
    """The sample's process tree in each task a listing holds (:func:`sample_process_trees`).

    ``by_task`` maps each task (``""`` for a listing that states none) to its
    tree; ``identities`` names every listed process by its task and id, the
    guest's pid an alias (``schemas.process_identity``); ``names`` are the
    images of every task's tree.
    """

    by_task: Mapping[str, SampleTree]
    identities: Any
    names: frozenset[str]

    def place(self, pid: Any, task: str | None = None) -> str:
        """Where the process a record names by ``pid`` (in ``task`` where stated) is.

        ``WRITER_IN_TREE`` for a process of its task's tree,
        ``WRITER_OUTSIDE`` for a listed process outside it,
        ``WRITER_DISPUTED`` for one process of a disputed lineage
        (:meth:`disputed`), ``WRITER_UNSETTLED`` for one the
        listing does not settle otherwise (a number more than one listed
        process answers to), ``WRITER_UNLISTED`` for a number no listed
        process answers to.
        """
        keys = self.identities.keys(pid, task)
        if not keys:
            return WRITER_UNLISTED
        if len(keys) > 1:
            return WRITER_UNSETTLED
        (key,) = keys
        tree = self.by_task.get(key.task)
        if tree is not None and any(key.id == one for one, _name in tree.disputed):
            return WRITER_DISPUTED
        if tree is None or key.id in tree.unsettled:
            return WRITER_UNSETTLED
        return WRITER_IN_TREE if key.id in tree.pids else WRITER_OUTSIDE

    def is_foreign(self, pid: Any, task: str | None = None) -> bool:
        """Whether ``pid`` is ``WRITER_OUTSIDE`` a tree that names a process of the sample.

        A task whose listing names none of the sample's places nothing outside it.
        """
        if self.place(pid, task) != WRITER_OUTSIDE:
            return False
        (key,) = self.identities.keys(pid, task)
        tree = self.by_task[key.task]
        return bool(tree.names or tree.pids or tree.unsettled)

    def disputed(self, pid: Any, task: str | None = None) -> str:
        """The process ``pid`` names where :meth:`place` finds it ``WRITER_DISPUTED``.

        As the network block names a traffic record's process: ``<image>
        (procid N)``, or ``procid N`` where the listing names no image, N the
        report's id. ``""`` for a pid placed otherwise.
        """
        if self.place(pid, task) != WRITER_DISPUTED:
            return ""
        (key,) = self.identities.keys(pid, task)
        for one, name in sorted(self.by_task[key.task].disputed):
            if one == key.id:
                return f"{name} (procid {one})" if name else f"procid {one}"
        return ""


def sample_process_trees(roots: list[Any], file_name: str = "", sha256: str = "") -> ProcessTrees:
    """The sample's process tree per task, by :func:`sample_process_tree`'s rule.

    A report of several tasks gives each task's processes ids of the task's
    own, so each task's listed processes (each root with what is listed under
    it, the root's ``task``) are read on their own; a listing that states no
    task is one tree, as it always was. Every listed process is named by its
    task and id, the guest's pid it states an alias.
    """
    from malspark.schemas.process_identity import ProcessIdentities

    grouped: dict[str, list[Any]] = {}
    listed: list[tuple[Any, str, Any]] = []
    # (a node, the task of the root it is listed under, ``None`` for a root)
    stack: list[tuple[Any, str | None]] = [(node, None) for node in reversed(roots)]
    while stack:
        node, above = stack.pop()
        task = above if above is not None else str(_node_field(node, "task") or "")
        if above is None:
            grouped.setdefault(task, []).append(node)
        listed.append((_node_field(node, "pid"), task, _node_field(node, "guest_pid")))
        stack.extend((child, task) for child in reversed(list(_node_field(node, "children") or [])))
    # One listing: an id it holds twice in a task names neither process.
    identities = ProcessIdentities()
    identities.add_listing(listed)
    by_task = {task: sample_process_tree(held, file_name, sha256) for task, held in grouped.items()}
    names = frozenset(name for tree in by_task.values() for name in tree.names)
    return ProcessTrees(by_task=by_task, identities=identities, names=names)


# Where :func:`process_placement` places a listed process: in the sample's
# tree or outside it; ``PLACED_UNSTATED`` for every process of a listing that
# names no process of the sample.
PLACED_IN_TREE = "tree"
PLACED_OUTSIDE = "outside"
PLACED_UNSTATED = ""
# A process outside the tree that carries a pid a process of the tree carries,
# records no lineage of its own (no parent pid, listed as a root) and names the
# same image as that process, or none: another reading of that process, so not
# placed. A reading that names another image is another process, outside.
# Nor is one whose parent chain stops at a pid two listed processes carry, one
# of them of the tree, nor one that states nothing where the sample is known by
# a copy of it alone.
PLACED_UNSETTLED = "unsettled"

_QUOTED = re.compile(r'"([^"]*)"')


def _image_of(name: str) -> str:
    """The image a listed name names: its path's file name, lower case; ``""`` for none.

    The path is the text inside the first pair of quotes of a quoted name, and
    otherwise the text before the first ``(``: a listing's note after the
    image (``rundll32.exe (cmdline: ...)``) is not part of it, and a path with
    spaces (``C:\\Program Files\\Foo\\foo.exe``) keeps them.
    """
    text = name or ""
    quoted = _QUOTED.search(text)
    path = quoted.group(1) if quoted else text.split("(", 1)[0]
    return path.strip().replace("\\", "/").rsplit("/", 1)[-1].strip().lower()


def process_placement(
    roots: list[Any], file_name: str = "", sha256: str = "", *, whole: bool = False
) -> list[tuple[Any, str]]:
    """Each listed process, in listing order, with where the sample's lineage rule places it.

    The rule of :func:`sample_process_tree`, read per listed process rather
    than per pid: a process with no recorded pid that runs the submitted file
    is placed by its own fact, and two processes that carry one pid are each
    placed by their own lineage. Where no process is the sample's, no process
    is placed (``PLACED_UNSTATED``): the listing says nothing either way. A process
    that records no lineage of its own and carries a pid a process of the
    tree carries, naming the same image as that process or none, is a reading
    of it (``PLACED_UNSETTLED``); one naming another image is another process.
    Unsettled too is a process whose parent chain stops at a pid several
    listed processes carry, one of them of the tree, and one whose row states
    nothing where the rows know the sample by a copy of it alone (``whole``,
    :func:`_placed`).
    """
    placed = _placed(roots, file_name, sha256, whole)
    tree_images: dict[str, set[str]] = {}
    for i in placed.tree:
        if placed.nodes[i][1]:
            tree_images.setdefault(placed.nodes[i][1], set()).add(_image_of(placed.nodes[i][2]))
    out: list[tuple[Any, str]] = []
    for index, (node, pid, name) in enumerate(placed.nodes):
        if not placed.tree:
            where = PLACED_UNSTATED
        elif index in placed.tree:
            where = PLACED_IN_TREE
        elif index in placed.unsure:
            where = PLACED_UNSETTLED
        elif (
            index not in placed.linked
            and pid in tree_images
            and (not _image_of(name) or _image_of(name) in tree_images[pid])
        ):
            where = PLACED_UNSETTLED
        else:
            where = PLACED_OUTSIDE
        out.append((node, where))
    return out


def tree_statements(
    nodes: list[Any], file_name: str = "", sha256: str = "", *, whole: bool = False
) -> list[bool | None]:
    """What each row of one task's flat listing states under :data:`SAMPLE_TREE_KEY`.

    :func:`process_placement`'s answer in the key's words: ``True`` in the
    sample's tree, ``False`` outside it, ``None`` where the listing does not say.
    """
    said = {PLACED_IN_TREE: True, PLACED_OUTSIDE: False}
    placed = process_placement(nodes, file_name, sha256, whole=whole)
    return [said.get(where) for _node, where in placed]


def process_sides(
    roots: Iterable[Any], file_name: str = "", sha256: str = "", *, whole: bool = False
) -> dict[int, bool]:
    """The side of each listed process the rule settles, by the ``id`` of its node.

    :func:`tree_statements` over a listing with what is listed under each
    root, each task's processes on their own (:func:`placement_by_task`).
    """
    said = {PLACED_IN_TREE: True, PLACED_OUTSIDE: False}
    return {
        id(node): said[where]
        for node, where in placement_by_task(roots, file_name, sha256, whole=whole)
        if where in said
    }


def placement_by_task(
    roots: Iterable[Any], file_name: str = "", sha256: str = "", *, whole: bool = False
) -> list[tuple[Any, str]]:
    """:func:`process_placement` of each task's processes on their own, since a pid is the task's.

    Each root with what is listed under it is its ``task``'s; a listing that
    states no task is one.
    """
    tasks: dict[str, list[Any]] = {}
    for root in roots:
        tasks.setdefault(str(_node_field(root, "task") or ""), []).append(root)
    return [
        placed
        for held in tasks.values()
        for placed in process_placement(held, file_name, sha256, whole=whole)
    ]


def sides_by_lineage(rows: Sequence[Mapping[str, Any]], lineages: Sequence[str]) -> list[Any]:
    """What each row of a launched run's listing states of its side by its launch lineage alone.

    For a listing kept before its rows stated a side: ``rows`` give each
    process's ``pid``, ``ppid``, ``name`` and ``task``, ``lineages`` what the
    launch record gave it (:data:`LINEAGE_KEY`), ``""`` for nothing. The record
    marked every process of the sample's, so an unmarked one is another's where
    the listing settles it; one marked otherwise states nothing.
    """
    said = {LINEAGE_SAMPLE: True, LINEAGE_LAUNCHER: False}
    nodes = [
        {**row, SAMPLE_TREE_KEY: said.get(lineage)}
        for row, lineage in zip(rows, lineages, strict=True)
    ]
    sides = process_sides(nodes, whole=True)
    return [
        said.get(lineage) if lineage else sides.get(id(node))
        for node, lineage in zip(nodes, lineages, strict=True)
    ]


# The field a process row is marked by where its image is the submitted file
# as the sandbox started it (:func:`started_by_the_sandbox`), left out where
# not; the words every surface that renders the row writes beside it
# (:func:`staged_words`); and the sentence an answer holding such a row carries
# once, under :data:`STAGED_NOTE_KEY` (:func:`staged_note`, by the number of
# rows it holds marked).
STAGED_KEY = "staged_by_sandbox"
STAGED_WORDS = "the sandbox started the submitted file from this path"
STAGED_NOTE_KEY = "staged_by_sandbox_note"
STAGED_NOTE = (
    f"The row marked {STAGED_KEY} is the first process that runs the submitted file, "
    "started by no process that runs it, at a path the report does not show written "
    "during the run: the sandbox started the submitted file from there."
)


def staged_note(count: int) -> str:
    """The sentence beside ``count`` rows marked :data:`STAGED_KEY`.

    :data:`STAGED_NOTE`, word for word, for one row; the same fact stated of
    each row for more.
    """
    if count <= 1:
        return STAGED_NOTE
    return (
        f"Each of the {count} rows marked {STAGED_KEY} is the first process of its own "
        "lineage that runs the submitted file, started by no process that runs it, at a "
        "path the report does not show written during the run: the sandbox started the "
        "submitted file from each row's path."
    )


def started_by_the_sandbox(
    roots: list[Any],
    file_name: str = "",
    sha256: str = "",
    written: Callable[[], list[str] | None] | None = None,
    shipped: Callable[[str], bool] | None = None,
) -> list[Any]:
    """The listed process whose image is the submitted file as the sandbox started it, per task.

    ``roots`` are the report's processes as :func:`process_lineage` reads
    them from its own record (the document's one reading of a process row,
    never a view's printed rows). A process qualifies that runs the
    submitted file (its name or its digest, :func:`runs_the_submitted_file`),
    whose image is that file, and that starts the sample's tree by that fact: no process its
    parent chain reaches runs the file (:func:`_placed`'s links). A copy the
    sample makes of itself and runs is under a process that runs the file:
    behaviour, never this. A process that names the file only on its command
    line (``rundll32.exe <file>,#1``) has another image and is not it, and a
    listing that runs the file under a name the reading does not know names
    none.

    The mark is given only where the record does not contradict it:

    * where a qualifying process states a parent and a process of its task
      states no id, or the parent's number names more than one process of the
      task (``schemas.process_identity``), the parent cannot be told, and
      nothing of that task is marked;
    * a process's image is the path its row states (``image_path``), its
      name only where the row states no path, as :func:`_image_path` writes
      it; a process whose image is a path the system itself ships
      (``shipped``: the caller reads the platform's catalogue of shipped
      paths) is no candidate; an image that states no folder and whose name
      the system ships cannot be told and is no candidate either. The
      sandbox's own flag on a process is not read: it stands on the sample's
      children and the desktop's processes, not on the process the sandbox
      started;
    * a process under a listed one that is no program the system ships, by
      whatever steps, is no candidate (:func:`_started_by_the_system`): that one may
      be the sample under a name the reading does not know, and its child a copy
      the sample installed under its submitted name;
    * a path the report shows written during the run (``written``, the paths
      :func:`written_during_the_run` reads, read once and only where a
      process qualifies) is the sample's doing and never this: an image that
      states no folder is read against the written paths' file names; where
      the reader records no file writes at all (``None``), nothing is marked;
    * at most one process of a task is marked: the one the record states
      started first (``first_seen``, :func:`_started_order`), and none where
      the starts of those that qualify cannot be compared.

    Each task's processes are read on their own, a process being its task and
    its id; in listing order.
    """
    from malspark.schemas.process_identity import TASK_KEY, ProcessIdentities

    if not (file_name or sha256):
        return []
    grouped: dict[str, list[Any]] = {}
    for node in roots:
        grouped.setdefault(str(_node_field(node, TASK_KEY) or ""), []).append(node)
    paths: tuple[frozenset[str], frozenset[str]] | None = None
    found: set[int] = set()
    for task, held in grouped.items():
        placed = _placed(held, file_name, sha256)
        qualifying: list[tuple[Any, str]] = []
        told: dict[int, bool] = {}
        outside: set[int] = set()
        for index in sorted(placed.runs):
            parent = placed.parents[index]
            node, _pid, name = placed.nodes[index]
            if (parent is None or parent not in placed.by_file) and runs_the_submitted_file(
                name, "", file_name, sha256
            ):
                image = str(_node_field(node, "image_path") or "") or name
                qualifying.append((node, _image_path(image)))
                if _started_by_the_system(index, placed, shipped, told):
                    outside.add(id(node))
        if not qualifying or not _parents_told(qualifying, held, task, ProcessIdentities()):
            continue
        qualifying = [
            (node, path)
            for node, path in qualifying
            if id(node) in outside and not (shipped is not None and shipped(path))
        ]
        if not qualifying:
            continue
        if paths is None:
            stated = written() if written is not None else []
            if stated is None:
                return []
            paths = _written_paths(stated)
        full, names = paths
        kept = [
            (node, path)
            for node, path in qualifying
            if path not in full and not (_is_bare(path) and path in names)
        ]
        first = _started_first([(_node_field(node, "first_seen"), id(node)) for node, _p in kept])
        if first is not None:
            found.add(first)
    return [node for node in _listed(roots) if id(node) in found]


# The kernel's own processes, which run no image file: a listing names them and states no path,
# so no catalogue of shipped paths holds them.
_KERNEL_ROWS = frozenset(
    {
        "system",
        "registry",
        "secure system",
        "memory compression",
        "[system process]",
        "system idle process",
    }
)


def _started_by_the_system(
    index: int, placed: _Placed, shipped: Callable[[str], bool] | None, told: dict[int, bool]
) -> bool:
    """Whether every listed process above ``index`` is a program the system ships or the
    kernel's own (:data:`_KERNEL_ROWS`, by the name alone), or none is listed. ``told`` keeps
    each process's answer, so a chain is walked once."""
    chain: list[int] = []
    above = placed.parents[index]
    while above is not None and above not in told:
        told[above] = False  # a chain that comes back to itself names no start
        chain.append(above)
        above = placed.parents[above]
    answer = above is None or told[above]
    for one in reversed(chain):
        node, _pid, name = placed.nodes[one]
        image = _image_path(str(_node_field(node, "image_path") or "") or name)
        answer = told[one] = (
            answer and shipped is not None and (image in _KERNEL_ROWS or shipped(image))
        )
    return answer


def _parents_told(qualifying: list[tuple[Any, str]], held: list[Any], task: str, ids: Any) -> bool:
    """Whether the parent each qualifying process states names at most one process of its task.

    Read through the one process identity: where a process of the task
    states no id, a stated parent cannot be told from it, and a number one
    listing holds twice, or that two processes answer to, names none.
    """
    keys = ids.add_listing((_node_field(node, "pid"), task, "") for node in _listed(held))
    unnamed = any(key is None for key in keys)
    for node, _path in qualifying:
        parent = _node_field(node, "ppid")
        if pid_text(parent) and (unnamed or len(ids.keys(parent, task, alias=False)) > 1):
            return False
    return True


def process_lineage(processes: list[Any]) -> list[dict[str, Any]]:
    """The report's processes as :func:`started_by_the_sandbox` reads them, one per row, in order.

    Each row read the one way the document reads a process row
    (``schemas.sandbox_document``: :data:`PROCESS_ID_KEYS`,
    :data:`PROCESS_PARENT_KEYS`, :data:`PROCESS_NAME_KEYS`,
    :data:`PROCESS_IMAGE_PATH_KEYS`), whichever reader built it: its id, its
    parent's id, its name and the path of its image where it states one; its
    command line, task and stated start. A row that is not a mapping is ``{}``.
    """
    from malspark.schemas.sandbox_document import (
        PROCESS_ID_KEYS,
        PROCESS_IMAGE_PATH_KEYS,
        PROCESS_NAME_KEYS,
    )

    out: list[dict[str, Any]] = []
    for proc in processes:
        if not isinstance(proc, Mapping):
            out.append({})
            continue
        extra = proc.get("extra")
        out.append(
            {
                "pid": _first_id(proc, PROCESS_ID_KEYS),
                "ppid": _first_id(proc, PROCESS_PARENT_KEYS),
                "name": _first_text(proc, PROCESS_NAME_KEYS),
                "image_path": _first_text(proc, PROCESS_IMAGE_PATH_KEYS),
                "command_line": str(proc.get("command_line") or proc.get("cmd") or ""),
                "task": str(extra.get(PROCESS_TASK_KEY) or "")
                if isinstance(extra, Mapping)
                else "",
                "first_seen": proc.get("first_seen"),
            }
        )
    return out


def _first_id(row: Mapping[str, Any], fields: tuple[str, ...]) -> str:
    """The first id one of ``fields`` states on ``row`` (:func:`pid_text`); ``""`` for none."""
    return next((pid_text(row.get(f)) for f in fields if pid_text(row.get(f))), "")


def _first_text(row: Mapping[str, Any], fields: tuple[str, ...]) -> str:
    """The first of ``fields`` ``row`` fills, as text; ``""`` for none."""
    return next((str(row[f]) for f in fields if row.get(f)), "")


# The parts a report records files written during the run in: the files the
# sandbox collected and its file-write operations, each read where the
# reader declares it fills it (``Reading.fills``), every one where no reader
# is known.
FILE_WRITE_PARTS: tuple[str, ...] = (
    "dropped_files",
    "file_writes",
    "summary.write_files",
    "summary.wrote_files",
    "summary.modified_files",
)


def written_during_the_run(document: Any, reading: Reading | None) -> list[str] | None:
    """Every path ``document`` records as written during the run; ``None`` where it records none.

    The parts of :data:`FILE_WRITE_PARTS` the reader declares it fills: a
    collected file's guest paths and names (:func:`_dropped_paths`, and each
    field the reader declares holds a guest path), a file-write operation's
    path. ``None`` where none of those parts is in the document at all: the
    record does not say what was written, which is not that nothing was. With
    no reader every part is read, and a part counts only where it is not
    empty, since a composed document lays out every part, empty or not.
    """
    from malspark.schemas.sandbox_document import place

    parts = [p for p in FILE_WRITE_PARTS if reading is None or p in reading.fills]
    guest = reading.guest_path_fields if reading is not None else ()
    held = False
    out: list[str] = []
    for part in parts:
        rows = place(document, part)
        if part == "dropped_files" and not isinstance(rows, list) and isinstance(document, Mapping):
            # A document written before the parts were declared named the list so.
            rows = document.get("dropped_files")
        if not isinstance(rows, list):
            continue
        # With no reader, a part a composed document lays out empty states
        # nothing: only a part that shows a write says writes are recorded.
        held = held or reading is not None or bool(rows)
        for row in rows:
            if isinstance(row, Mapping):
                if is_memory_region(row, reading):
                    continue
                out.extend(_dropped_paths(row))
                out.extend(str(row[f]) for f in guest if isinstance(row.get(f), str) and row[f])
            elif isinstance(row, str) and row.strip():
                out.append(row)
    return out if held else None


def copies_of_the_submitted(
    rows: Iterable[Any], digests: Iterable[str], reading: Reading | None = None
) -> frozenset[str]:
    """The guest paths, as :func:`_whole_path` writes them, of the dropped files among ``rows``
    that are the submitted file.

    By a SHA-256 the row states that is one of ``digests``, and by a whole
    path: a file name alone names no file, since a copy called like a system
    process would claim every one of them. A process whose image is one of
    these paths runs the submitted file, whoever started it.
    """
    wanted = {str(one).strip().lower() for one in digests} - {""}
    guest = reading.guest_path_fields if reading is not None else ()
    out: set[str] = set()
    for row in rows if wanted else ():
        if (
            not isinstance(row, Mapping)
            or str(row.get("sha256") or "").strip().lower() not in wanted
            or is_memory_region(row, reading)
        ):
            continue
        stated = [*_dropped_paths(row), *(str(row[f]) for f in guest if row.get(f))]
        out.update(_whole_path(one) for one in stated if _GUEST_PATH_RE.match(one.strip()))
    return frozenset(out)


def runs_a_copy(image: str, copies: Collection[str]) -> bool:
    """Whether a process whose image is ``image`` runs one of :func:`copies_of_the_submitted`."""
    return bool(copies) and _whole_path(image) in copies


def _whole_path(text: str) -> str:
    """A path as two of them are compared whole: lower case, backslashes, unquoted.

    Nothing of it is taken for a listing's note: ``Program Files (x86)`` is
    part of a path.
    """
    quoted = _QUOTED.match(text.strip())
    return (quoted.group(1) if quoted else text).strip().replace("/", "\\").lower()


def _image_path(name: str) -> str:
    """A listed image as a written path is compared with it: lower case, backslashes, unquoted.

    The path inside the first pair of quotes of a quoted name, else the text
    before a listing's note (``(cmdline: ...)``), as :func:`_image_of` reads it.
    """
    quoted = _QUOTED.search(name or "")
    path = quoted.group(1) if quoted else (name or "").split("(", 1)[0]
    return path.strip().strip('"').strip("'").replace("/", "\\").lower()


def _is_bare(path: str) -> bool:
    """Whether a compared path states no folder: a file name alone."""
    return "\\" not in path


def _written_paths(paths: Iterable[str]) -> tuple[frozenset[str], frozenset[str]]:
    """The written paths as :func:`_image_path` writes them, and their file names."""
    full = frozenset(key for key in (_image_path(str(p)) for p in paths) if key)
    return full, frozenset(key.rsplit("\\", 1)[-1] for key in full)


# A start a record states as a timestamp: a date, then a time of day, read in
# the order its text sorts in where every value has the one form.
_STARTED_AT_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?")


def _started_order(value: Any) -> tuple[str, Any] | None:
    """A process's stated start as an order key: a number, or a timestamp; ``None`` for none.

    A number (a sandbox's offset from the run's start) is compared as one; a
    timestamp by its text, only with one of the same form (each digit in the
    same place, the same separators), which sorts in time order. Anything
    else states no order.
    """
    text = "" if value is None or isinstance(value, bool) else str(value).strip()
    if not text:
        return None
    try:
        return ("number", float(text))
    except ValueError:
        pass
    if _STARTED_AT_RE.fullmatch(text):
        return ("time " + re.sub(r"\d", "0", text), text)
    return None


def _started_first(starts: list[tuple[Any, int]]) -> int | None:
    """The process the record states started first, of those given; ``None`` where it states none.

    One process is the first. Of several, every one must state a start of one
    form (:func:`_started_order`) and one must come before every other: a
    tie, a process with no stated start, or two forms state no order.
    """
    if len(starts) <= 1:
        return starts[0][1] if starts else None
    keyed = [(_started_order(value), key) for value, key in starts]
    if any(order is None for order, _key in keyed) or len({o[0] for o, _ in keyed if o}) != 1:
        return None
    ordered = sorted(((o[1], key) for o, key in keyed if o), key=lambda one: one[0])
    if ordered[1][0] == ordered[0][0]:
        return None
    return ordered[0][1]


def _listed(roots: list[Any]) -> list[Any]:
    """Every listed process, each root followed by what is listed under it, in order."""
    out: list[Any] = []
    stack = list(reversed(roots))
    while stack:
        node = stack.pop()
        out.append(node)
        stack.extend(reversed(list(_node_field(node, "children") or [])))
    return out


def staged_words(row: Any) -> str:
    """The words a rendered process row carries beside it where it is marked :data:`STAGED_KEY`.

    ``""`` for any other row. The one reading of the mark: the pack's line,
    the ledger's table, the report's process tree and its figure each write
    these words beside the row.
    """
    return STAGED_WORDS if _node_field(row, STAGED_KEY) is True else ""


# On a flow's row stored by an earlier run, where the sandbox's own flag was
# read as a lineage beside the submitted file: which of the two alone named
# the flow's process as the sample's. ``"file"``: it runs the submitted file
# or descends from a process that does. ``"marked"``, or ``"orig"`` on the
# oldest rows: only the flag stood on it. No row is written with it;
# :func:`flow_row_read` reads one by today's rule.
LINEAGE_DISPUTED_KEY = "lineage_disputed"
LINEAGE_MARKED = "marked"
LINEAGE_FILE = "file"
LINEAGE_MARKED_STORED = "orig"


def flow_row_read(row: dict[str, Any]) -> dict[str, Any]:
    """A flow's row as its process is placed by the submitted file alone.

    A row stored with :data:`LINEAGE_DISPUTED_KEY` states
    :data:`SAMPLE_TREE_KEY` in its place: the sample's where the submitted
    file named its process, outside the tree where the sandbox's flag alone
    did. Any other row is itself.
    """
    which = row.get(LINEAGE_DISPUTED_KEY)
    if which not in (LINEAGE_FILE, LINEAGE_MARKED, LINEAGE_MARKED_STORED):
        return row
    kept = {key: value for key, value in row.items() if key != LINEAGE_DISPUTED_KEY}
    return {**kept, SAMPLE_TREE_KEY: which == LINEAGE_FILE}


# On a flow's row whose process is outside the sample's tree: the processes of
# the tree the sandbox's own signatures record acting on that process (a write
# into its memory, a thread created in it), each with the signature that says
# so. The flow stays outside the tree; the publish rule states the link beside
# the process it names, for the judge who decides the address.
ACTED_ON_KEY = "acted_on_by"
# How many of them a row names, and the key that says there are more: many
# flows of one process many processes acted on cost their sum.
ACTED_ON_NAMED = 8
ACTED_ON_MORE_KEY = "acted_on_by_more"
# The keys a flow's row states the process that made it under, which an HTTP
# request riding on that flow takes from it (``triage_overview_to_sandbox_report``).
TRAFFIC_PROCESS_KEYS: tuple[str, ...] = (
    "procid",
    "pid",
    TRAFFIC_PROCESS_KEY,
    SAMPLE_TREE_KEY,
    FLOW_PROCESS_KEY,
    PROCESS_UNLISTED_KEY,
    ACTED_ON_KEY,
    ACTED_ON_MORE_KEY,
)


def _ancestors(parent: Mapping[Any, Any], nodes: set[Any]) -> set[Any]:
    """Every listed process up the parent chains of ``nodes``, ``nodes`` left out.

    Each chain is walked only up to a process already reached, so the walk
    costs time linear in the list.
    """
    out: set[Any] = set()
    for node in nodes:
        current = parent.get(node)
        while current is not None and current in parent and current not in out:
            out.add(current)
            current = parent.get(current)
    return out - nodes


def _reach(parent: dict[Any, Any], roots: set[Any]) -> set[Any]:
    """Every listed process whose parent chain reaches one of ``roots``, the roots included.

    Each process's answer is settled once: a chain is walked only up to the
    first process already settled, and every process on it takes that answer,
    so a long chain or many processes cost time linear in the list.
    """
    settled: dict[Any, bool] = {}
    for procid in parent:
        chain: list[Any] = []
        on_chain: set[Any] = set()
        current, reaches = procid, False
        while current:
            if current in settled:
                reaches = settled[current]
                break
            if current in roots:
                reaches = settled[current] = True
                break
            if current in on_chain:
                break
            on_chain.add(current)
            chain.append(current)
            current = parent.get(current)
        for node in chain:
            settled[node] = reaches
    return {procid for procid in parent if settled.get(procid)}


class _Lineage:
    """What one task's process records say about the sample's process tree."""

    def __init__(
        self,
        tree: Collection[str],
        outside: Collection[str],
        images: Mapping[str, str],
        stated: list[bool | None],
        acted_on: Mapping[str, list[dict[str, str]]],
    ) -> None:
        self.tree = frozenset(tree)
        # The listed processes stated to be outside the tree; one in neither
        # is one the listing does not settle.
        self.outside = frozenset(outside)
        self.images = dict(images)
        # What each listed process's row states (:func:`tree_statements`), in
        # the order the task lists them.
        self.stated = stated
        # The tree's processes a signature records acting on each listed
        # process outside it (:data:`ACTED_ON_KEY`).
        self.acted_on = dict(acted_on)


def _submitted_as(task: Mapping[str, Any], sample: Mapping[str, Any]) -> list[tuple[str, str]]:
    """The names and digests the submitted file runs under in one task of a report.

    The sample's own, and the ones the task's report states for its target:
    of a submitted archive the sandbox runs a member, under the member's name
    and digest.
    """
    own = task.get("task")
    stated = [sample, own] if isinstance(own, Mapping) else [sample]
    return [(str(one.get("target") or ""), str(one.get("sha256") or "")) for one in stated]


def _sample_process_tree(task: dict[str, Any], sample: dict[str, Any]) -> _Lineage:
    """The sample's process tree in one task, read from the submitted file.

    The processes that run the file the task ran (:func:`_submitted_as`: a
    name or a digest, equal and never contained) and the ones whose parent
    chain (``procid_parent``) reaches one, by :func:`sample_process_tree`'s
    rule. ``orig``, the flag the report gives a process, is not read: the
    desktop's own processes carry it and the submitted program's first
    process does not. A process whose image is a file the task dumped with the
    submitted digest runs it too (:func:`copies_of_the_submitted`), started by
    whomever. Where such copies alone are known, the sample's own process is
    listed under a name the reading does not know, so only they and what they
    started are stated. Where no process runs the file, nothing is stated.
    """
    submitted = _submitted_as(task, sample)
    copies = copies_of_the_submitted(_rows(task.get("dumped")), [one[1] for one in submitted])
    own_process = False
    nodes: list[dict[str, Any]] = []
    for proc in _rows(task.get("processes")):
        # Each process by its id in one text form (``pid_of``): an id of a
        # type that cannot be one is not stated. The guest's numbers name a
        # process only where its row gives it no id of the list's own.
        own = bool(proc.get("procid"))
        name = str(proc.get("image") or proc.get("name") or "")
        command_line = str(proc.get("cmd") or "")
        node: dict[str, Any] = {
            "pid": pid_of(proc.get("procid" if own else "pid")),
            "ppid": pid_of(proc.get("procid_parent" if own else "ppid")),
            "name": name,
        }
        runs = any(runs_the_submitted_file(name, command_line, *one) for one in submitted)
        own_process = own_process or runs
        if runs or runs_a_copy(name, copies):
            node[SAMPLE_TREE_KEY] = True
        nodes.append(node)
    tree = sample_process_tree(nodes, whole=own_process)
    stated = tree_statements(nodes, whole=own_process)
    # As the report writes them, for a reader: the case is the file's own.
    images = {node["pid"]: flow_image(node["name"]) for node in nodes if node["pid"]}
    outside = set(images) - tree.pids - tree.unsettled if True in stated else set()
    return _Lineage(tree.pids, outside, images, stated, _acted_on(task, tree.pids, images))


def _acted_on(
    task: Mapping[str, Any], tree: Collection[str], images: Mapping[str, str]
) -> dict[str, list[dict[str, str]]]:
    """``{process outside the tree: the tree's processes that acted on it}``, by the task's
    signatures: each indicator naming a process of the tree as its source and a listed process
    outside it as its target. Linear in the indicators."""
    out: dict[str, dict[str, dict[str, str]]] = {}
    for signature in _rows(task.get("signatures")):
        for indicator in _rows(signature.get("indicators")):
            target = _indicator_pid(indicator, _INDICATOR_TARGET_KEYS[:1])
            source = _indicator_pid(indicator, _INDICATOR_SOURCE_KEYS[:1])
            if source in tree and target in images and target not in tree:
                out.setdefault(target, {}).setdefault(
                    source,
                    {
                        "process": images.get(source, ""),
                        TRAFFIC_PROCESS_KEY: source,
                        "signature": str(signature.get("name") or "").strip(),
                    },
                )
    return {target: list(by.values()) for target, by in out.items()}


def _state_acted_on(row: dict[str, Any], acting: list[dict[str, str]]) -> None:
    """Give ``row`` the processes that acted on its own, up to :data:`ACTED_ON_NAMED`."""
    if acting:
        row[ACTED_ON_KEY] = [dict(one) for one in acting[:ACTED_ON_NAMED]]
    if len(acting) > ACTED_ON_NAMED:
        row[ACTED_ON_MORE_KEY] = True


# The name the publish rule's sentence on a stored disputed row gives the
# sandbox whose flag it read, where the row names none: the one format such a
# row was read from (``core.legacy_tool_tables``).
LINEAGE_STORED_MARKED_BY = reader_display_name(STORED_LINEAGE_MARKER_FORMAT)


def _flow_attribution(flow: dict[str, Any], lineage: _Lineage) -> dict[str, Any]:
    """What one Triage flow says about the process that made it, and its network facts.

    ``procid`` and ``pid`` as the flow gives them; ``sample_process_tree`` only
    where the report settles it (see ``SAMPLE_TREE_KEY``); for a listed
    process outside the tree its image (``FLOW_PROCESS_KEY``), which is what
    the publish rule names when it refuses the row; the destination's AS
    number, AS organisation and country where Triage recorded them.
    """
    out: dict[str, Any] = {}
    stated = flow.get(_TRIAGE_TRAFFIC_PROCESS_FIELD)
    procid = pid_of(stated)
    if stated not in (None, ""):
        out["procid"] = stated
    if procid:
        # The id in the text form the process list is keyed by, on both sides.
        out[TRAFFIC_PROCESS_KEY] = procid
        if procid in lineage.tree:
            out[SAMPLE_TREE_KEY] = True
        elif procid in lineage.outside:
            out[SAMPLE_TREE_KEY] = False
            if lineage.images.get(procid):
                out[FLOW_PROCESS_KEY] = lineage.images[procid]
            _state_acted_on(out, lineage.acted_on.get(procid, []))
        elif lineage.images and procid not in lineage.images:
            out[PROCESS_UNLISTED_KEY] = True
    if flow.get("pid") not in (None, ""):
        out["pid"] = flow.get("pid")
    for key in ("as_num", "as_org", "country"):
        if flow.get(key) not in (None, ""):
            out[key] = flow[key]
    return out


# Where a run's launch arguments were carried by a generated launcher
# (``providers.launcher``): the lineage :func:`attribute_the_launcher` gives a
# process, under :data:`LINEAGE_KEY` of its ``extra`` and of a flow's row. The
# launcher's processes are the platform's, not the sample's; the sample's are
# the process that runs the generated sample member and everything it started.
# The key is the platform's own: a sandbox's field of that name is taken out
# at intake (``schemas.sandbox_document.unearned_marks_removed``).
LINEAGE_LAUNCHER = "launcher"
LINEAGE_SAMPLE = "sample"
# The task a reader listed a process or a flow in, on the process's ``extra``
# and on the flow's row, where the report holds several tasks whose process
# ids are each the task's own (Triage's behavioural tasks): a process is the
# pair of its task and its id, never its id alone.
PROCESS_TASK_KEY = "platform_task"
# Beside a dropped file's lineage: which of the platform's files it is. The
# archive's members are unpacked in the guest, and a sandbox may list them
# among the files written: neither is a file the sample wrote.
LINEAGE_REASON_KEY = "platform_lineage_reason"
DROPPED_LAUNCHER = "the generated launcher"
DROPPED_SAMPLE = "the submitted sample, unpacked"
# A file the launcher's own process wrote or dumped (its memory regions, a
# file its script host writes on start): the launcher's, by the writer's
# lineage in the row's own task, where the started program did not reach the
# launcher's process in that task. Where it did, the row stays among the
# sample's files, marked with the launcher's lineage as not established.
DROPPED_BY_LAUNCHER = "written by the generated launcher's process"
DROPPED_BY_LAUNCHER_REACHED = (
    "written by the generated launcher's process, which the started program reached "
    "in that task: the launcher's attribution is not established"
)
LINEAGE_LAUNCHER_UNSETTLED = "launcher, not established"
# A file a script host naming the launcher wrote in a task that states the
# parent of the process running the sample, where no such host is an ancestor
# of the sample's tree: it stays among the sample's files, marked with the
# launcher's lineage as not established.
DROPPED_BY_UNCONFIRMED_HOST = (
    "written by a script host naming the generated launcher that is an ancestor of no "
    "process of the sample's tree: the launcher's attribution is not established"
)
# The platform's keys on a dropped file's row, set again on each reading.
_DROPPED_PLATFORM_KEYS = frozenset({LINEAGE_KEY, LINEAGE_REASON_KEY, MEMBER_FACT_KEY})
# The values of the report's ``LAUNCHER_ATTRIBUTION_KEY`` mark: the sample's
# own processes were told apart from the launcher's in every task that lists
# a process, or they were not, and why (:func:`attribution_not_established`).
ATTRIBUTION_ESTABLISHED = "established"
ATTRIBUTION_NOT_ESTABLISHED = "not established"
# The per-task signatures a reader keeps whole (``task.signatures``), whose
# rows name the processes an overview's signature of the same name may not.
TASK_SIGNATURES_CHANNEL = "task.signatures"
# What the sandbox's own score and family judged, beside them in ``cti``: the
# archive run from the launcher, which was seen to start the sample, or which
# was not.
CTI_ANALYSED_KEY = "analysed"
# On a signature's row of the view that names a process of the sample's tree: whether one of
# the tree acts in its indicators, or they name one only as acted on and every acting one is
# listed outside it. Left out where the report does not settle who acted.
IN_TREE_AS_KEY = "in_tree_as"
IN_TREE_ACTING, IN_TREE_ACTED_ON = "acting", "acted on"
# On a signature's row of the view of which no process is read, by its marks or its
# indicators: the sandbox watches the whole guest, so whose act it describes is
# not stated.
WHOSE_ACT_KEY = "act_of"
WHOSE_ACT_NOT_STATED = "not stated: no process of it is read"


def act_not_stated(row: Mapping[str, Any]) -> bool:
    """Whether a signature's row says that whose act it is is not stated, in the words of any
    version."""
    return str(row.get(WHOSE_ACT_KEY) or "").startswith("not stated")


# Which of the sandbox's tasks its score and its family come from, where the
# report holds several: ``{"score": [...], "family": [...]}``, each task by its
# name and its kind, an empty list where the report names none.
CTI_TASKS_KEY = "from_tasks"
CTI_ANALYSED_LAUNCHER = (
    "the submitted archive, run from its picked launcher script, which started the sample: "
    "the launcher's own behaviour is part of what the sandbox scored"
)
CTI_ANALYSED_LAUNCHER_UNSEEN = (
    "the submitted archive, run from its picked launcher script; the report does not show "
    "the script starting the sample: the launcher's own behaviour is part of what the "
    "sandbox scored"
)


def attribution_not_established(reason: str) -> str:
    """The ``LAUNCHER_ATTRIBUTION_KEY`` mark of a report whose sample was not told apart."""
    return f"{ATTRIBUTION_NOT_ESTABLISHED}: {reason}"


@dataclass(frozen=True)
class _LauncherNames:
    """What a launch record's launcher block names: the generated members, hosts and digests."""

    # Each member's file name, and its path inside the archive (lower case,
    # forward slashes): the two are one for a member at the archive's root.
    sample: str
    script: str
    hosts: frozenset[str]
    script_sha256: str
    sample_sha256: str
    sample_path: str = ""
    script_path: str = ""


def _member_path(value: Any) -> str:
    """An archive member's path inside the archive, lower case with forward slashes."""
    return "/".join(p for p in str(value or "").strip().lower().replace("\\", "/").split("/") if p)


def _launcher_names(launcher: Any) -> _LauncherNames | None:
    """The generated names a launch record's launcher block holds; ``None`` without all three."""
    if not isinstance(launcher, Mapping):
        return None
    sample_path = _member_path(launcher.get("sample_member"))
    script_path = _member_path(launcher.get("launcher_member"))
    hosts = launcher.get("script_host_images")
    images = frozenset(
        str(h).strip().lower() for h in (hosts if isinstance(hosts, list | tuple) else []) if h
    )
    if not (sample_path and script_path and images):
        return None
    return _LauncherNames(
        sample_path.rsplit("/", 1)[-1],
        script_path.rsplit("/", 1)[-1],
        images,
        str(launcher.get("launcher_sha256") or "").strip().lower(),
        str(launcher.get("sample_sha256") or "").strip().lower(),
        sample_path,
        script_path,
    )


_Node = tuple[str, str]


def _folder(path: str) -> str:
    """The folder of a guest path, lower case with forward slashes; ``""`` for a bare name."""
    text = path.strip().strip('"').strip("'").replace("\\", "/")
    return text.rsplit("/", 1)[0].rstrip("/").lower() if "/" in text else ""


def _archive_root(folder: str, member_path: str) -> str:
    """The folder the archive was unpacked into, from the folder its member ``member_path`` is in.

    ``""`` where the folder does not end in the member's own folder inside the archive.
    """
    inner = member_path.rsplit("/", 1)[0] if "/" in member_path else ""
    if not inner:
        return folder
    return folder[: -len(inner) - 1] if folder.endswith("/" + inner) else ""


# A guest path that names its place whole: a drive's, a share's or a root's.
_PLACED_PATH = re.compile(r"^(?:[a-z]:/|/)")


def _guest_place(path: str) -> str:
    """A written file's guest path, lower case with forward slashes; ``""`` for one not whole.

    The guest a launcher runs in is Windows, whose paths are read without case.
    """
    text = path.strip().strip('"').strip("'").replace("\\", "/").lower()
    return text if _PLACED_PATH.match(text) else ""


def _dropped_paths(row: Mapping[str, Any]) -> list[str]:
    """The guest paths and names a dropped-file row gives its file under."""
    out: list[str] = []
    for key in ("name", "filepath", "path", "guest_paths"):
        value = row.get(key)
        for one in value if isinstance(value, list) else [value]:
            if isinstance(one, str) and one.strip():
                out.append(one)
    return out


def _signature_nodes(
    pids: list[str], by_pid: Mapping[str, set[_Node]], task: str | None = None
) -> set[_Node] | None:
    """The listed processes a signature's pids name; ``None`` where a pid names none.

    With ``task``, the pids are that task's; without, a pid names the process
    of that id in every task that lists one.
    """
    nodes: set[_Node] = set()
    for pid in pids:
        found = {node for node in by_pid.get(pid, set()) if task is None or node[0] == task}
        if not found:
            return None
        nodes |= found
    return nodes


# The fields a written file names the processes that wrote it under where its
# reader declares none of its own (``Reading.dropped_writer_fields``).
DROPPED_WRITER_FIELDS: tuple[str, ...] = ("pids", "pid", "process_id")


# The field a written file states its size under where its reader declares
# none of its own, or the row states none it declares
# (``Reading.dropped_size_fields``).
DROPPED_SIZE_FIELDS: tuple[str, ...] = ("size",)


def dropped_size(row: Mapping[str, Any], reading: Reading | None) -> Any:
    """The size a written file's row states, ``None`` where it states none.

    Every field the row's reader declares states a size is read, in its
    order, then :data:`DROPPED_SIZE_FIELDS`; the first one the row states (any
    value but ``None`` or an empty text) is the size, as the row states it.
    """
    declared = reading.dropped_size_fields if reading is not None else ()
    for key in (*declared, *DROPPED_SIZE_FIELDS):
        value = row.get(key)
        if value not in (None, ""):
            return value
    return None


# The field a request record states its User-Agent header under where its
# reader declares none of its own (``Reading.request_user_agent_fields``).
REQUEST_USER_AGENT_FIELDS: tuple[str, ...] = ("user_agent",)


def request_user_agent(row: Mapping[str, Any], reading: Reading | None) -> str:
    """The User-Agent header a request record states, ``""`` where it states none.

    Every field the record's reader declares states it is read, in its order,
    then :data:`REQUEST_USER_AGENT_FIELDS`; the first text one states is it.
    """
    declared = reading.request_user_agent_fields if reading is not None else ()
    for key in (*declared, *REQUEST_USER_AGENT_FIELDS):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return ""


def dropped_writer(row: Mapping[str, Any], reading: Reading | None) -> tuple[list[str], str]:
    """The ids a written file's row names its writer by, and the guest's pid beside them.

    The ids are read from every field the row's reader declares holds one
    (``Reading.dropped_writer_fields``, else :data:`DROPPED_WRITER_FIELDS`),
    each once in the order read, a field joining several with commas
    (``"1536,908"``); the guest's pid from the first field the reader
    declares holds it, where it is another number. A row whose id fields
    name none is named by the guest's pid alone, an alias the process
    identity reads (``schemas.process_identity``).
    """
    declared = reading.dropped_writer_fields if reading is not None else ()
    pids: list[str] = []
    for key in declared or DROPPED_WRITER_FIELDS:
        value = row.get(key)
        for one in value if isinstance(value, list) else [value]:
            if not isinstance(one, int | str) or isinstance(one, bool):
                continue
            for text in str(one).split(","):
                pid = pid_of(text)
                if pid and pid not in pids:
                    pids.append(pid)
    guest_fields = reading.dropped_guest_pid_fields if reading is not None else ()
    guest = next((pid for key in guest_fields if (pid := pid_of(row.get(key)))), "")
    if not pids:
        return ([guest] if guest else []), ""
    return pids, (guest if guest not in pids else "")


# What a row of the dropped files' list that is a dumped memory region states
# under ``operation``, in the view's answer and in the report: the process it
# names is the one whose memory was dumped, never a writer. A row that states
# none is a written file.
MEMORY_DUMP = "memory dump"
# How a row says it is a region where no reader declares how its source does:
# its kind, or a memory address or a region's size, on a row with neither path
# nor digest. A plain length says nothing of memory: a file has one too.
REGION_KIND = "region"
_REGION_FIELDS: tuple[str, ...] = ("addr", "address", "base_address", "region_size")
_DIGEST_FIELDS: tuple[str, ...] = ("sha256", "sha1", "md5", "sha512")
_PATH_FIELDS: tuple[str, ...] = ("path", "filepath", "guest_paths")
_WHOLE_PATH_RE = re.compile(r"[A-Za-z]:[\\/]|[\\/%]")


# A path from the root of a drive or of the system: never a bare file name, nor
# a path below a folder the row does not name.
_GUEST_PATH_RE = re.compile(r"""["']?(?:[A-Za-z]:[\\/]|[\\/])""")


def is_memory_region(row: Mapping[str, Any], reading: Reading | None) -> bool:
    """Whether a row of the dropped files' list is a dumped memory region, no written file.

    What the row's reader declares its source writes on one decides
    (``Reading.dropped_region_marks``). Any other row is a region only where
    it plainly is: it states neither a path nor a digest, and calls itself a
    region or states a memory address or a region's size.
    """
    declared = reading.dropped_region_marks if reading is not None else ()
    if any(row.get(field) == value for field, value in declared):
        return True
    if any(row.get(key) for key in (*_DIGEST_FIELDS, *_PATH_FIELDS)):
        return False
    if _WHOLE_PATH_RE.match(str(row.get("name") or "")):
        return False
    return row.get("kind") == REGION_KIND or any(
        row.get(key) not in (None, "") for key in _REGION_FIELDS
    )


# How many of the listed rows are memory regions, in the dropped-files view's
# answer and in the section index; an answer without it was written before the
# view said which rows are.
MEMORY_REGIONS_KEY = "memory_regions"
# How many of the listed rows the platform's own launcher left, in the section index.
PLATFORM_FILES_KEY = "platform_files"


def dumped_from_memory(row: Mapping[str, Any], answer: Mapping[str, Any]) -> bool:
    """Whether a row of ``answer``, the dropped-files view's, is a memory region.

    By what the view states (:data:`MEMORY_DUMP`); a row of an answer stored
    before the view stated it (no :data:`MEMORY_REGIONS_KEY`) is read by what
    it says of itself.
    """
    if row.get("operation") == MEMORY_DUMP:
        return True
    return MEMORY_REGIONS_KEY not in answer and is_memory_region(row, None)


def dropped_split(rows: Iterable[Any], reading: Reading | None) -> tuple[int, int, int]:
    """The dropped files' list counted: files, memory regions, the launcher's rows.

    The launcher's are the rows the launch record gives to the platform's own
    launcher, of either kind; every other row is a file or a region.
    """
    files = regions = launcher = 0
    for row in rows:
        if isinstance(row, Mapping) and row.get(LINEAGE_KEY) == LINEAGE_LAUNCHER:
            launcher += 1
        elif isinstance(row, Mapping) and is_memory_region(row, reading):
            regions += 1
        else:
            files += 1
    return files, regions, launcher


def dropped_words(files: int, regions: int, launcher: int) -> str:
    """How a line counts the dropped files' list: files, memory regions, the launcher's rows.

    The rows of the platform's launcher are of either kind and never the
    run's own, so they are counted apart as what the list holds more.
    """
    words = f"{files} files"
    if regions:
        words += f" and {regions} memory regions"
    if launcher:
        words += f", and {launcher} more rows left by the platform's own launcher"
    return words


def side_of_processes(trees: ProcessTrees, pids: Iterable[str], task: str = "") -> bool | None:
    """Whether a record's processes are the sample's (:data:`SAMPLE_TREE_KEY`), ``None``: not said.

    ``True`` where one of them is in the sample's tree, ``False`` where every
    one is listed outside it in a task whose listing names a process of the
    sample, ``None`` for anything the report does not settle.
    """
    named = list(pids)
    places = [trees.place(pid, task or None) for pid in named]
    if any(place not in (WRITER_IN_TREE, WRITER_OUTSIDE) for place in places):
        return None
    if WRITER_IN_TREE in places:
        return True
    tasks = {key.task for pid in named for key in trees.identities.keys(pid, task or None)}
    if not tasks or not all(trees.by_task[one].reached for one in tasks):
        return None
    return False


# How published text names the side a row states under :data:`SAMPLE_TREE_KEY`.
SIDE_WORDS = {
    True: "in the sample's process tree",
    False: "outside the sample's process tree",
}


def side_words(row: Mapping[str, Any]) -> str:
    """The words of the side ``row`` states for its process, ``""`` where it states none."""
    side = row.get(SAMPLE_TREE_KEY)
    return SIDE_WORDS[side] if isinstance(side, bool) else ""


# What becomes of a written file the sample wrote that a member's facts touch
# (:data:`MEMBER_FACT_KEY`): it holds the member's digest away from the
# member's place, or it sits at the member's place with another digest.
MEMBER_COPIED = "a copy of the archive member, away from the member's place"
MEMBER_CHANGED = "at the archive member's place, with another digest"
# A file a process of the sample's tree wrote at a member's place, or under a
# member's name, whose digest does not show it changed: the sample's, never
# the member's copy.
MEMBER_WRITTEN = "at the archive member's place or under its name, written by the sample's process"


# The fields a signature's indicator names its source process and the process
# it acted on under: the process list's own id first, then the guest's pid.
_INDICATOR_SOURCE_KEYS: tuple[str, ...] = ("procid", "pid", "process_id")
_INDICATOR_TARGET_KEYS: tuple[str, ...] = ("procid_target", "pid_target", "target_pid")


def _indicator_pid(indicator: Mapping[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        pid = pid_of(indicator.get(key))
        if pid:
            return pid
    return ""


def _reached_launcher_tasks(
    report: SandboxReport, by_pid: Mapping[str, set[_Node]], launcher_nodes: set[_Node]
) -> set[str]:
    """The tasks in which a process not of the launcher's acted on a launcher process.

    Read from the signatures' indicators that name the process acted on (a
    write into its memory, a thread created in it, a handle opened on it):
    one whose target is a launcher process and whose source is not, or names
    none, reaches the launcher in that task. The per-task signatures
    (:data:`TASK_SIGNATURES_CHANNEL`) are read in their own task; a
    signature's marks naming no task are read in each task that lists the
    target's id. Linear in the indicators.
    """
    out: set[str] = set()
    sources: list[tuple[str | None, Any]] = [
        (None, signature.marks) for signature in report.signatures
    ]
    for row in report.channels.get(TASK_SIGNATURES_CHANNEL) or []:
        if isinstance(row, dict) and isinstance(row.get(TASK_ROWS_KEY), list):
            listed_in = str(row.get(TASK_KEY) or "")
            sources.extend(
                (listed_in, signature.get("indicators"))
                for signature in row[TASK_ROWS_KEY]
                if isinstance(signature, dict)
            )
    for task, indicators in sources:
        for indicator in indicators if isinstance(indicators, list) else []:
            if not isinstance(indicator, Mapping):
                continue
            target = _indicator_pid(indicator, _INDICATOR_TARGET_KEYS)
            if not target:
                continue
            source = _indicator_pid(indicator, _INDICATOR_SOURCE_KEYS)
            for node in by_pid.get(target, ()):
                if task is not None and node[0] != task:
                    continue
                from_launcher = bool(source) and (node[0], source) in launcher_nodes
                if node in launcher_nodes and not from_launcher:
                    out.add(node[0])
    return out


def _members(names: _LauncherNames) -> tuple[tuple[str, str, str, str], ...]:
    """Each archive member: its path inside the archive, its file name, its digest, its reason."""
    return (
        (names.script_path, names.script, names.script_sha256, DROPPED_LAUNCHER),
        (names.sample_path, names.sample, names.sample_sha256, DROPPED_SAMPLE),
    )


def _member_places(names: _LauncherNames, roots: set[str]) -> list[set[str]]:
    """Each member's places in the guest, one per folder the archive was unpacked into.

    Built once per report: a hostile report's many folders and many rows
    cost their sum, never their product.
    """
    return [{f"{root}/{path}" for root in roots} for path, _n, _s, _r in _members(names)]


def _member_reading(
    row: Mapping[str, Any],
    names: _LauncherNames,
    roots: set[str],
    places: list[set[str]],
    by_sample: bool = False,
) -> tuple[str, dict[str, Any] | None, bool]:
    """Whether a written file is the platform's copy of an archive member, and what it says else.

    ``(reason, fact, unplaced)``. A file is a member's copy only at the
    member's place (``places``, :func:`_member_places`), the folder the
    archive was unpacked into joined with the member's path inside it,
    holding the member's digest where the row states one. Elsewhere, a file
    with a member's digest is the sample's, stated as a copy of the member,
    and one at the member's place with another digest is the sample's,
    stated as changed (``fact``). A row that states no whole guest path, or
    a report whose launcher folder is not known, is read by its names and
    digest (:func:`_the_member`), and a member found so is ``unplaced``. A
    row one of whose writers is a process of the sample's tree
    (``by_sample``) is never a member's copy: where it would be one, it is
    the sample's, stated as written there (:data:`MEMBER_WRITTEN`).
    """
    paths = _dropped_paths(row)
    digest = str(row.get("sha256") or "").strip().lower()
    members = _members(names)
    placed = {_guest_place(path) for path in paths} - {""}

    def written(path: str, sha256: str, at: set[str]) -> dict[str, Any]:
        fact = MEMBER_COPIED if digest and digest == sha256 and not placed & at else MEMBER_WRITTEN
        return {"fact": fact, "member": path, "member_at": sorted(at), "at": paths}

    if not roots or not placed:
        files = {_basename(path) for path in paths}
        where = {_folder(path) for path in paths} - {""}
        # A copy elsewhere in the guest, where the report shows the launcher's
        # folder, is the sample's own doing (a copy of itself it wrote).
        if not (roots and where and not where & roots):
            for (path, name, sha256, reason), at in zip(members, places, strict=True):
                if _the_member(name, sha256, files, digest, bool(roots)):
                    if by_sample:
                        return "", written(path, sha256, at), False
                    return reason, None, True
        return "", None, False
    for (path, _name, sha256, reason), at in zip(members, places, strict=True):
        if placed & at and (not digest or not sha256 or digest == sha256):
            if by_sample:
                return "", written(path, sha256, at), False
            return reason, None, False
    for (path, _name, sha256, _reason), at in zip(members, places, strict=True):
        if not sha256 or not digest:
            continue
        fact = ""
        if placed & at and digest != sha256:
            fact = MEMBER_CHANGED
        elif digest == sha256 and not placed & at:
            fact = MEMBER_COPIED
        if fact:
            return "", {"fact": fact, "member": path, "member_at": sorted(at), "at": paths}, False
    return "", None, False


def _the_member(name: str, sha256: str, files: set[str], digest: str, folder_known: bool) -> bool:
    """Whether a written file is the archive's member ``name``, by its name or its digest.

    Where the launcher's folder is known, either says it. With no folder
    known a digest alone is not enough (the sample's own copy of itself has
    the sample's digest): the member's name must match too, and the digest,
    where both are known.
    """
    named = name in files
    same = bool(sha256) and digest == sha256
    if folder_known:
        return named or same
    return named and (same or not sha256 or not digest)


def _by_task(rows: Iterable[Any]) -> dict[str, list[dict[str, Any]]]:
    """``rows`` by the task each states (:data:`PROCESS_TASK_KEY`), ``""`` for none."""
    out: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if isinstance(row, dict):
            out.setdefault(str(row.get(PROCESS_TASK_KEY) or ""), []).append(row)
    return out


def hosts_not_established(roots: Iterable[Any], launcher: Any) -> set[int]:
    """The listed script hosts whose attribution to ``launcher`` is not established.

    By the ``id`` of each one's node, for a stored listing whose nodes keep no
    lineage: :func:`attribute_the_launcher`'s own reading of the listing
    (:data:`LINEAGE_LAUNCHER_UNSETTLED`). Empty for a launch record that does
    not name the launcher and its hosts.
    """
    listed: list[tuple[Any, SandboxProcess]] = []
    # (a node, the task of the root it is listed under)
    pending = [(root, str(_node_field(root, "task") or "")) for root in roots]
    while pending:
        node, task = pending.pop()
        proc = SandboxProcess.model_construct(
            pid=_node_field(node, "pid"),
            ppid=_node_field(node, "ppid"),
            name=str(_node_field(node, "name") or ""),
            command_line=str(_node_field(node, "command_line") or ""),
            extra={PROCESS_TASK_KEY: task},
        )
        listed.append((node, proc))
        pending.extend((child, task) for child in _node_field(node, "children") or [])
    report = SandboxReport(provider="stored", source_format="stored")
    report.processes = [proc for _node, proc in listed]
    attribute_the_launcher(report, launcher)
    return {
        id(node)
        for node, proc in listed
        if proc.extra.get(LINEAGE_KEY) == LINEAGE_LAUNCHER_UNSETTLED
    }


def attribute_the_launcher(report: SandboxReport, launcher: Any) -> None:
    """Mark, in place, what in ``report`` is the generated launcher's and what the sample's.

    ``launcher`` is the launch record's launcher block
    (``providers.submission.launch_record``): the names and digests the
    platform generated for the archive it submitted. One rule for every
    sandbox, read from the neutral report alone, a process being the pair of
    its task (:data:`PROCESS_TASK_KEY`) and its id:

    * the sample's tree is rooted at each process whose image's file name is
      the sample member, or whose image is a dropped file with its digest
      (:func:`copies_of_the_submitted`), and holds everything those started
      (``lineage: "sample"``), a script host the sample itself started
      included; a task where such copies alone run is read below as one where
      the tree is not rooted, since the member's own process is not known;
    * a process whose image is one of the record's script host images and
      whose command line names the launcher member, and that the sample did
      not start, is the launcher's (``lineage: "launcher"``), where the task
      states the parent of a process running the sample as a process it
      lists, only as an ancestor of a process of the sample's tree; where no
      such host is one there, no host is the launcher's: the hosts outside the
      sample's tree, their flows and the files they alone wrote are marked
      :data:`LINEAGE_LAUNCHER_UNSETTLED` and stay in the sample's view, and
      the report says the attribution was not established; in a
      task where the sample's tree is rooted, so is every process it started
      outside that tree, and in a task where it is not, the host alone: what
      it started is attributed to no one, since the sample may be among it
      under another name;
    * a process's row and a flow's state their attribution
      (``SAMPLE_TREE_KEY``) by that tree, a
      flow of the launcher's process says so, and a flow of a process
      attributed to no one states nothing; a request that carries part of
      its shared flow id's flows, the rest of an answer this reading may
      change, is marked as such (:data:`TRAFFIC_FLOWS_UNSETTLED_KEY`);
    * a signature every process of which is the launcher's, in every task
      that lists it, is moved to the :data:`LAUNCHER_SIGNATURES_CHANNEL`
      channel, marked, so its techniques and indicators are never read as
      the sample's; one that names no process takes its processes from the
      per-task signatures of the same name (:data:`TASK_SIGNATURES_CHANNEL`),
      whose launcher rows are marked the same way, and one that still names
      none stays, counted (``UNATTRIBUTED_SIGNATURES_KEY``);
    * a dropped file that is the launcher script or the unpacked sample at
      the member's own place (the folder the archive was unpacked into,
      joined with the member's path inside it, compared without case) and
      holding the member's digest where the row states one, is marked as the
      platform's with its reason (:data:`LINEAGE_REASON_KEY`), never a file
      the sample wrote; a file with a member's digest elsewhere, or at the
      member's place with another digest, is the sample's, with that stated
      (:data:`MEMBER_FACT_KEY`); a row that states no whole guest path, or a
      report whose launcher folder is not known, is read by member name or
      digest and each member found so is counted
      (``UNPLACED_MEMBER_FILES_KEY``); a row one of whose writers is a
      process of the sample's tree in its task is never a member's copy: it
      is the sample's, with the member stated (:data:`MEMBER_WRITTEN`,
      :data:`MEMBER_CHANGED` or :data:`MEMBER_COPIED`);
    * a dropped file every writing process of which is the launcher's, read
      in the row's own task (the process list's own id first), is marked as
      the platform's, :data:`DROPPED_BY_LAUNCHER`, where no signature of that
      task shows another process acting on the launcher's process
      (:func:`_reached_launcher_tasks`); where one does, it stays the
      sample's, marked :data:`LINEAGE_LAUNCHER_UNSETTLED`; a row naming no
      task in a report listing processes by task is credited to no one by its
      writer; both are counted (``UNSETTLED_LAUNCHER_FILES_KEY``), the rows
      credited too (``LAUNCHER_FILES_KEY``); a row that names no writer keeps
      the reading above, and no row is taken out;
    * the report says whether the sample's processes were told apart
      (``LAUNCHER_ATTRIBUTION_KEY``), and the sandbox's score and family are
      stated to be its analysis of the archive run from the launcher
      (:data:`CTI_ANALYSED_KEY`).

    An id several processes of a task carry names none of them: each is read by
    its own row, and where one is the sample's or the launcher's, what a
    process under that id started, and its flows, state nothing.

    Run again on the same report, it gives the same report. A record that
    names no launcher leaves the report as it came.
    """
    names = _launcher_names(launcher)
    if names is None:
        return
    # Which fields name a written file's writer, as the report's reader declares.
    provider, source_format, read_from = reader_of(report)
    reading = normaliser_reading(source_format, provider, read_from)
    parent: dict[_Node, _Node | None] = {}
    images: dict[_Node, str] = {}
    by_pid: dict[str, set[_Node]] = {}
    roots: set[_Node] = set()
    # Of the roots, those that run the member under its own name.
    named: set[_Node] = set()
    hosts: set[_Node] = set()
    # Each row's own parent and whether it runs the sample, and the ids that
    # several rows of a task carry: such an id names no one process, so no
    # chain is followed through it, as in the listing's own rule
    # (:func:`process_placement`).
    rows: dict[int, tuple[_Node | None, bool]] = {}
    several: set[_Node] = set()
    # The folders the archive was unpacked into, as the launcher's and the
    # sample's processes show them (:func:`_archive_root`).
    folders: set[str] = set()
    copies = {
        task: copies_of_the_submitted(held, [names.sample_sha256], reading)
        for task, held in _by_task(report.dropped_files).items()
    }
    for proc in report.processes:
        proc.extra.pop(LINEAGE_KEY, None)
        proc.extra.pop(SAMPLE_TREE_KEY, None)
        pid = pid_text(proc.pid)
        if not pid:
            continue
        task = str(proc.extra.get(PROCESS_TASK_KEY) or "")
        node = (task, pid)
        ppid = pid_text(proc.ppid)
        above = (task, ppid) if ppid else None
        image = _image_of(proc.name)
        if node in parent:
            several.add(node)
            parent[node] = None
            if images[node] != flow_image(proc.name):
                images[node] = ""
        else:
            parent[node] = above
            images[node] = flow_image(proc.name)
        by_pid.setdefault(pid, set()).add(node)
        runs_it = image == names.sample or runs_a_copy(proc.name, copies.get(task, ()))
        rows[id(proc)] = (above, runs_it)
        if image == names.sample:
            roots.add(node)
            named.add(node)
            quoted = _QUOTED.search(proc.name)
            folder = _folder(quoted.group(1) if quoted else proc.name.split("(", 1)[0])
            folders.add(_archive_root(folder, names.sample_path))
        elif runs_it:
            # The sample's copy of itself, under another name.
            roots.add(node)
        elif image in names.hosts:
            # A quoted path keeps its spaces; an unquoted one is a word.
            scripts = [
                word
                for word in _QUOTED.findall(proc.command_line)
                if _basename(word) == names.script
            ] or [
                word
                for word in re.split(r"[\s,]+", proc.command_line)
                if _basename(word) == names.script
            ]
            if scripts:
                hosts.add(node)
                folders.update(_archive_root(_folder(t), names.script_path) for t in scripts)
    folders.discard("")
    rooted = {node[0] for node in named}
    shared_hosts = hosts & several
    roots, hosts = roots - several, hosts - several
    sample_tree = _reach(parent, roots)
    # An id several rows carry, one of them the sample's or the launcher's:
    # what it started is not settled, and neither is what is said under it.
    shared = (
        shared_hosts
        | {
            (str(proc.extra.get(PROCESS_TASK_KEY) or ""), pid_text(proc.pid))
            for proc in report.processes
            if (own := rows.get(id(proc))) and (own[1] or own[0] in sample_tree)
        }
        & several
    )
    open_nodes = _reach(parent, shared) - sample_tree
    # Where a task states the parent of a process running the sample as a
    # process it lists, the launcher's process is also an ancestor of a
    # process of the sample's tree: a script host the sample started outside
    # its own tree is not the launcher's. A task that states no such parent,
    # or in which no process runs the sample, keeps the rule above alone. In
    # a task where no host is such an ancestor, no host is the launcher's:
    # the hosts outside the sample's tree are marked with the launcher's
    # lineage as not established, nothing of theirs leaves the sample's
    # view, and the report says the attribution was not established there.
    parented = {root[0] for root in named - several if parent.get(root) in parent}
    ancestors = _ancestors(parent, sample_tree)
    chained = {h[0] for h in hosts if h in ancestors}
    unconfirmed = {
        h for h in hosts - sample_tree if h[0] in rooted & parented and h[0] not in chained
    }
    hosts = {h for h in hosts if h[0] not in rooted & parented or h in ancestors}
    reached = _reach(parent, hosts - sample_tree) - sample_tree
    launcher_nodes = {n for n in reached if n[0] in rooted} | {
        n for n in hosts - sample_tree if n[0] not in rooted
    }
    for proc in report.processes:
        node = (str(proc.extra.get(PROCESS_TASK_KEY) or ""), pid_text(proc.pid))
        if node in several:
            # Each of them by its own row.
            above, runs_it = rows[id(proc)]
            if runs_it or above in sample_tree:
                proc.extra[LINEAGE_KEY] = LINEAGE_SAMPLE
                proc.extra[SAMPLE_TREE_KEY] = True
            elif above in launcher_nodes:
                proc.extra[LINEAGE_KEY] = LINEAGE_LAUNCHER
                proc.extra[SAMPLE_TREE_KEY] = False
            elif node[0] in rooted and above not in open_nodes and node not in shared_hosts:
                proc.extra[SAMPLE_TREE_KEY] = False
        elif node in open_nodes:
            continue
        elif node in sample_tree:
            proc.extra[LINEAGE_KEY] = LINEAGE_SAMPLE
            proc.extra[SAMPLE_TREE_KEY] = True
        elif node in launcher_nodes:
            proc.extra[LINEAGE_KEY] = LINEAGE_LAUNCHER
            proc.extra[SAMPLE_TREE_KEY] = False
        elif node in unconfirmed:
            proc.extra[LINEAGE_KEY] = LINEAGE_LAUNCHER_UNSETTLED
        elif node[0] in rooted and node in parent:
            proc.extra[SAMPLE_TREE_KEY] = False
    # A flow's row, and a request's that names its process (its own, or its
    # flow's), each flow's facts of a request on a shared flow id included.
    traffic: list[dict[str, Any]] = [
        row for row in (*report.network.tcp, *report.network.udp) if isinstance(row, dict)
    ]
    traffic += [row for row in (*report.network.http, *report.network.dns) if isinstance(row, dict)]
    traffic += [r.extra for r in report.network.dns_requests]
    traffic += [
        facts
        for row in list(traffic)
        if isinstance(row.get(TRAFFIC_FLOWS_KEY), list)
        for facts in row[TRAFFIC_FLOWS_KEY]
        if isinstance(facts, dict)
    ]
    for row in traffic:
        # Flows of a shared id left out of a request, of an answer this
        # reading may change: it cannot read them again (``TRAFFIC_FLOWS_NAMED``).
        left_out = row.get(TRAFFIC_FLOWS_LEFT_OUT_KEY)
        if isinstance(left_out, dict) and set(left_out) - TRAFFIC_FLOWS_SETTLED_ANSWERS:
            row[TRAFFIC_FLOWS_UNSETTLED_KEY] = True
        procid = pid_of(row.get(TRAFFIC_PROCESS_KEY))
        for key in (SAMPLE_TREE_KEY, LINEAGE_DISPUTED_KEY, LINEAGE_KEY):
            row.pop(key, None)
        acting = row.pop(ACTED_ON_KEY, None)
        more_acting = row.pop(ACTED_ON_MORE_KEY, None)
        node = (str(row.get(PROCESS_TASK_KEY) or ""), procid)
        if not procid or node not in parent:
            continue
        if node in sample_tree:
            row[SAMPLE_TREE_KEY] = True
            row.pop(FLOW_PROCESS_KEY, None)
            continue
        if node in open_nodes:
            # Its id, or one above it, names several processes.
            row.pop(FLOW_PROCESS_KEY, None)
            continue
        if node in unconfirmed:
            # A host naming the launcher above no process of the sample's
            # tree: whose its traffic is, the report does not settle. The
            # host is named, as the report names it.
            row[LINEAGE_KEY] = LINEAGE_LAUNCHER_UNSETTLED
            if images.get(node):
                row[FLOW_PROCESS_KEY] = images[node]
            else:
                row.pop(FLOW_PROCESS_KEY, None)
            continue
        if node[0] not in rooted and node not in launcher_nodes:
            # Started by the launcher where the sample's tree is not found:
            # the sample's or not, the report does not say.
            row.pop(FLOW_PROCESS_KEY, None)
            continue
        row[SAMPLE_TREE_KEY] = False
        if images.get(node):
            row[FLOW_PROCESS_KEY] = images[node]
        if node in launcher_nodes:
            row[LINEAGE_KEY] = LINEAGE_LAUNCHER
            continue
        # Of the processes that acted on this one, those of this reading's tree.
        still = [
            one
            for one in acting or []
            if isinstance(one, dict)
            and (node[0], pid_of(one.get(TRAFFIC_PROCESS_KEY))) in sample_tree
        ]
        if still:
            row[ACTED_ON_KEY] = still
            if more_acting:
                row[ACTED_ON_MORE_KEY] = True
    # The per-task signatures: each row's processes are its task's.
    by_name: dict[str, list[set[_Node] | None]] = {}
    for channel_row in report.channels.get(TASK_SIGNATURES_CHANNEL) or []:
        if not isinstance(channel_row, dict) or not isinstance(
            channel_row.get(TASK_ROWS_KEY), list
        ):
            continue
        task = str(channel_row.get(TASK_KEY) or "")
        marked: list[Any] = []
        for signature in channel_row[TASK_ROWS_KEY]:
            if not isinstance(signature, dict):
                marked.append(signature)
                continue
            plain = {k: v for k, v in signature.items() if k != LINEAGE_KEY}
            pids = _triage_indicator_pids(plain.get("indicators"))
            nodes = _signature_nodes(pids, by_pid, task) if pids else set()
            # A row naming no process may be the sample's: it keeps a
            # same-named signature from the launcher's channel.
            by_name.setdefault(str(plain.get("name") or ""), []).append(nodes if pids else None)
            if nodes and nodes <= launcher_nodes:
                marked.append({**plain, LINEAGE_KEY: LINEAGE_LAUNCHER})
            else:
                marked.append(plain if LINEAGE_KEY in signature else signature)
        channel_row[TASK_ROWS_KEY] = marked
    kept: list[SandboxSignatureRow] = []
    unattributed = 0
    for signature in report.signatures:
        signature.extra.pop(LINEAGE_KEY, None)
        pids = signature.pids or signature_pids({"marks": signature.marks})
        found: list[set[_Node] | None] = (
            [_signature_nodes(pids, by_pid)] if pids else by_name.get(signature.name, [])
        )
        if found and all(nodes and nodes <= launcher_nodes for nodes in found):
            report.channels.setdefault(LAUNCHER_SIGNATURES_CHANNEL, []).append(
                {**signature.model_dump(), LINEAGE_KEY: LINEAGE_LAUNCHER}
            )
            continue
        if not found:
            unattributed += 1
        kept.append(signature)
    report.signatures = kept
    reached = _reached_launcher_tasks(report, by_pid, launcher_nodes)
    tasked = any(node[0] for node in parent)
    places = _member_places(names, folders)
    unplaced = credited = unsettled = 0
    for index, dropped in enumerate(report.dropped_files):
        if not isinstance(dropped, dict):
            continue
        plain = {k: v for k, v in dropped.items() if k not in _DROPPED_PLATFORM_KEYS}
        # The row's writers, read within its own task, as a process is the
        # pair of its task and its id.
        writers, _guest = dropped_writer(plain, reading)
        task = str(plain.get(PROCESS_TASK_KEY) or "")
        nodes = {(task, pid) for pid in writers} if task or not tasked else set()
        reason, fact, at_no_place = _member_reading(
            plain, names, folders, places, by_sample=bool(nodes & sample_tree)
        )
        unplaced += at_no_place
        lineage = LINEAGE_LAUNCHER
        if writers and not reason:
            # Written by the launcher's own process.
            if task or not tasked:
                if nodes <= unconfirmed:
                    lineage, reason = LINEAGE_LAUNCHER_UNSETTLED, DROPPED_BY_UNCONFIRMED_HOST
                    unsettled += 1
                elif nodes <= launcher_nodes:
                    if task in reached:
                        # The started program reached the launcher's process:
                        # what it wrote may be the sample's doing, so it stays
                        # among the sample's files, marked.
                        lineage, reason = LINEAGE_LAUNCHER_UNSETTLED, DROPPED_BY_LAUNCHER_REACHED
                        unsettled += 1
                    else:
                        reason = DROPPED_BY_LAUNCHER
                        credited += 1
            elif any(n in launcher_nodes for pid in writers for n in by_pid.get(pid, ())):
                # A row whose task is not known is credited to no one by its
                # writer, and counted.
                unsettled += 1
        if reason:
            report.dropped_files[index] = {
                **plain,
                LINEAGE_KEY: lineage,
                LINEAGE_REASON_KEY: reason,
                **({MEMBER_FACT_KEY: fact} if fact else {}),
            }
        elif fact:
            report.dropped_files[index] = {**plain, MEMBER_FACT_KEY: fact}
        elif len(plain) != len(dropped):
            report.dropped_files[index] = plain
    tasks = {node[0] for node in parent}
    if not tasks:
        said = attribution_not_established("the report lists no process with an id")
    elif not rooted:
        said = attribution_not_established(f"no listed process runs {names.sample}")
    elif tasks - rooted:
        said = attribution_not_established(
            f"no listed process runs {names.sample} in task " + ", ".join(sorted(tasks - rooted))
        )
    elif unconfirmed:
        said = attribution_not_established(
            f"parents are stated, and no host naming {names.script} is an ancestor of the "
            "process running "
            + f"{names.sample} in task "
            + ", ".join(sorted({node[0] for node in unconfirmed}))
        )
    elif shared:
        said = attribution_not_established(
            "several processes, one of them the sample's or the launcher's, carry one id"
        )
    else:
        said = ATTRIBUTION_ESTABLISHED
    report.extras[LAUNCHER_ATTRIBUTION_KEY] = said
    report.extras[UNATTRIBUTED_SIGNATURES_KEY] = unattributed
    report.extras[UNPLACED_MEMBER_FILES_KEY] = unplaced
    report.extras[LAUNCHER_FILES_KEY] = credited
    report.extras[UNSETTLED_LAUNCHER_FILES_KEY] = unsettled
    report.cti[CTI_ANALYSED_KEY] = (
        CTI_ANALYSED_LAUNCHER if said == ATTRIBUTION_ESTABLISHED else CTI_ANALYSED_LAUNCHER_UNSEEN
    )


# What :func:`triage_overview_to_sandbox_report` can fill: the process list,
# the signatures, the dumped files, the flows split into TCP and UDP with a
# host row per destination, the DNS and HTTP requests with their names, and
# what the sandbox extracted. Every other list it leaves empty whatever the
# report holds. Given the overview alone it fills the signatures and the
# extracted items and nothing else: the processes, the dumped files and the
# network are read from the task reports.
TRIAGE_OVERVIEW_FILLS: frozenset[str] = frozenset({"signatures", "extracted"})
# The overview's blocks and a signature's fields the reader reads into places
# of their own; every other one is kept under its own name.
_TRIAGE_OVERVIEW_READ: frozenset[str] = frozenset({"sample", "signatures", "extracted"})
_TRIAGE_SIGNATURE_READ: frozenset[str] = frozenset({"name", "desc", "score", "indicators", "ttp"})
# A task report's blocks the reader reads into places of their own, and the
# fields of a flow and of a request it reads; every other one is kept.
_TRIAGE_TASK_READ: frozenset[str] = frozenset({"processes", "dumped", "network"})
# The field a task report's flow names its process under, by the process
# list's own id (``ReportReader.traffic_process_fields``).
TRIAGE_TRAFFIC_PROCESS_FIELDS: tuple[str, ...] = ("procid",)
_TRIAGE_TRAFFIC_PROCESS_FIELD = TRIAGE_TRAFFIC_PROCESS_FIELDS[0]
_TRIAGE_FLOW_READ: frozenset[str] = frozenset(
    {"proto", "dst", "procid", "pid", "as_num", "as_org", "country"}
)
# A request row's parts, by every name the task report writes each under: the
# DNS question and its answer, the HTTP request and its answer. One generation
# writes a question and its answer on one row (``domain_req``/``domain_resp``,
# ``web_req``/``web_resp``), another writes each on a row of its own
# (``dns_request``/``dns_response``, ``http_request``/``http_response``),
# naming the flow and the exchange's index on that flow; the parts' own fields
# are the same in both, apart from an HTTP message's headers (a mapping, or
# ``Name: value`` lines) and its status (a number, or its digits).
_DNS_QUESTION, _DNS_ANSWER, _HTTP_REQUEST, _HTTP_RESPONSE = "dnsq", "dnsa", "httpq", "httpa"
_TRIAGE_REQUEST_PARTS: Mapping[str, str] = {
    "domain_req": _DNS_QUESTION,
    "dns_request": _DNS_QUESTION,
    "domain_resp": _DNS_ANSWER,
    "dns_response": _DNS_ANSWER,
    "web_req": _HTTP_REQUEST,
    "http_request": _HTTP_REQUEST,
    "web_resp": _HTTP_RESPONSE,
    "http_response": _HTTP_RESPONSE,
}
_TRIAGE_REQUEST_READ: frozenset[str] = frozenset(_TRIAGE_REQUEST_PARTS)
# A request row with no part the reader reads is kept whole, per task, in the
# channel of its kind (the name of its first field that holds an object, or
# none): ``task.network.requests.<kind>``, so each such kind is counted by
# its channel's rows.
TRIAGE_UNREAD_REQUESTS_CHANNEL = "task.network.requests"
# The HTTP requests whose address cannot be taken apart (a port that is no
# port, a bracket never closed), each kept whole per task: no host, port or
# path is read from one, and the run says how many there were
# (``pipeline.sandbox_status.unread_addresses_reason``).
TRIAGE_UNREAD_URLS_CHANNEL = f"{TRIAGE_UNREAD_REQUESTS_CHANNEL}.unreadable_address"
# How many kinds of unread request rows a task keeps a channel each, and the
# longest name such a kind's channel takes: the rows of every further kind,
# or of a kind with a longer name, join the channel of rows of no kind, each
# labelled with how many kinds the task folded into it. No row is cut, and a
# kind the reader reads is never among them.
TRIAGE_UNREAD_KINDS = 16
TRIAGE_UNREAD_KIND_NAME = 64
TRIAGE_UNREAD_KINDS_FOLDED_KEY = "request_kinds_folded"
# The key a kept task block's row names its task by; the block itself is held
# under the document's grouped-rows key (``schemas.sandbox_document``).
TASK_KEY = "task_report"
TASK_ROWS_KEY = GROUP_ROWS_KEY


def _triage_exchanges(
    rows: list[dict[str, Any]],
) -> tuple[list[tuple[dict[str, dict[str, Any]], dict[str, Any]]], list[dict[str, Any]]]:
    """A task's request rows as exchanges, each its parts and its own fields; and the rows unread.

    A row's parts are read under every name :data:`_TRIAGE_REQUEST_PARTS`
    gives them, each part once (a second part of one kind on a row stays among
    the row's own fields). Rows naming the same flow and index are one
    exchange, a question and its answer written on rows of their own: a part
    joins the first exchange of its flow and index still waiting for it (an
    answer the first open question, a question the first answer written
    before it), in the order the rows come; a row naming no flow or no index
    is an exchange by itself. A row with no part read, and the rows of an
    exchange that holds an answer with no question or request, are returned
    apart, whole. Linear in the rows.
    """
    held: list[tuple[dict[str, dict[str, Any]], dict[str, Any], list[dict[str, Any]]]] = []
    unread: list[dict[str, Any]] = []
    # The exchanges of each flow and index waiting for a part, by that part,
    # in the order they were opened.
    waiting: dict[tuple[str, str, str], deque[int]] = {}
    for req in rows:
        parts: dict[str, dict[str, Any]] = {}
        own: dict[str, Any] = {}
        for key, value in req.items():
            kind = _TRIAGE_REQUEST_PARTS.get(key)
            if kind and isinstance(value, dict) and kind not in parts:
                parts[kind] = value
            else:
                own[key] = value
        if not parts:
            unread.append(req)
            continue
        flow, index = req.get("flow"), req.get("index")
        where = (str(flow), str(index)) if _scalar_id(flow) and _scalar_id(index) else None
        at = _waiting_for(waiting, where, parts, held) if where is not None else None
        if at is not None:
            held[at][0].update(parts)
            for key, value in own.items():
                held[at][1].setdefault(key, value)
            held[at][2].append(req)
        else:
            held.append((parts, own, [req]))
            at = len(held) - 1
        if where is not None:
            # What the exchange still waits for: each part's partner it lacks.
            for kind in held[at][0]:
                partner = _PART_PARTNER[kind]
                if partner not in held[at][0]:
                    waiting.setdefault((*where, partner), deque()).append(at)
    exchanges: list[tuple[dict[str, dict[str, Any]], dict[str, Any]]] = []
    for parts, own, kept in held:
        if _DNS_QUESTION in parts or _HTTP_REQUEST in parts:
            exchanges.append((parts, own))
        else:
            # An answer with nothing it answers: kept whole, never read as a request.
            unread.extend(kept)
    return exchanges, unread


def _read_url(value: Any) -> SplitResult | None:
    """A request's address taken apart, ``None`` for one whose host or port cannot be read."""
    try:
        parsed = urlsplit(str(value or ""))
        _ = parsed.hostname, parsed.port  # each raises on what it cannot read
    except ValueError:
        return None
    return parsed


def _marks(value: Any) -> list[Any]:
    """A signature's marks: the items as given, or the one value held in place of a list."""
    if isinstance(value, list | tuple | dict | str):
        return list(value)
    return [value] if value else []


def _flow_id(value: Any) -> str:
    """A flow's id as a request names it and as the flow lists it: one text form."""
    return str(value).strip()


def _flow_answer(facts: Mapping[str, Any]) -> str:
    """What one flow's process facts answer, as the reader states them: one word."""
    if facts.get(SAMPLE_TREE_KEY) is True:
        return "sample"
    if TRAFFIC_PROCESS_KEY not in facts:
        return "none"
    if facts.get(SAMPLE_TREE_KEY) is False:
        return "outside"
    if facts.get(PROCESS_UNLISTED_KEY) is True:
        return "unlisted"
    return "unstated"


# The answers of flows left out of a request that the launcher's reading never
# changes: a flow naming no process, and one naming a process its task does not
# list (``attribute_the_launcher`` reads a listed process only).
TRAFFIC_FLOWS_SETTLED_ANSWERS: frozenset[str] = frozenset({"none", "unlisted"})


def _request_process(flows: list[dict[str, Any]] | None, task: str) -> dict[str, Any]:
    """The process facts an HTTP request takes from the flows of the id it rode on.

    One flow, or several stating the same facts: those facts, flat on the
    request. Several stating different ones: each flow's facts under
    :data:`TRAFFIC_FLOWS_KEY`, so the request is the sample's when any of them
    is and another lineage's only when all name one, whatever their order; up
    to :data:`TRAFFIC_FLOWS_NAMED` flows of each answer, and how many of each
    were left out (:data:`TRAFFIC_FLOWS_LEFT_OUT_KEY`). Worked out once per
    flow id; linear in its flows.
    """
    if not flows:
        return {}
    by_facts: dict[str, dict[str, Any]] = {}
    for facts in flows:
        by_facts.setdefault(json.dumps(facts, sort_keys=True, default=str), facts)
    distinct = [by_facts[key] for key in sorted(by_facts)]
    if len(distinct) == 1:
        return {**distinct[0], PROCESS_TASK_KEY: task}
    carried: list[dict[str, Any]] = []
    seen: dict[str, int] = {}
    left_out: dict[str, int] = {}
    for facts in distinct:
        answer = _flow_answer(facts)
        seen[answer] = seen.get(answer, 0) + 1
        if seen[answer] <= TRAFFIC_FLOWS_NAMED:
            carried.append({**facts, PROCESS_TASK_KEY: task})
        else:
            left_out[answer] = left_out.get(answer, 0) + 1
    made: dict[str, Any] = {TRAFFIC_FLOWS_KEY: carried}
    if left_out:
        made[TRAFFIC_FLOWS_LEFT_OUT_KEY] = dict(sorted(left_out.items()))
    return made


def _copied(made: Mapping[str, Any]) -> dict[str, Any]:
    """A request's own copy of its flow id's facts (:func:`_request_process`), which are bounded."""
    out = dict(made)
    if isinstance(out.get(TRAFFIC_FLOWS_KEY), list):
        out[TRAFFIC_FLOWS_KEY] = [dict(facts) for facts in out[TRAFFIC_FLOWS_KEY]]
    if isinstance(out.get(TRAFFIC_FLOWS_LEFT_OUT_KEY), dict):
        out[TRAFFIC_FLOWS_LEFT_OUT_KEY] = dict(out[TRAFFIC_FLOWS_LEFT_OUT_KEY])
    return out


# Each part and the part that completes its exchange: a question and its answer.
_PART_PARTNER: Mapping[str, str] = {
    _DNS_QUESTION: _DNS_ANSWER,
    _DNS_ANSWER: _DNS_QUESTION,
    _HTTP_REQUEST: _HTTP_RESPONSE,
    _HTTP_RESPONSE: _HTTP_REQUEST,
}


def _waiting_for(
    waiting: dict[tuple[str, str, str], deque[int]],
    where: tuple[str, str],
    parts: Mapping[str, Any],
    held: list[tuple[dict[str, dict[str, Any]], dict[str, Any], list[dict[str, Any]]]],
) -> int | None:
    """The first exchange of ``where`` waiting for the row's parts and holding none of them.

    Exchanges that took the part since are dropped from the front as they are
    met, so each is passed over once: linear in the rows.
    """
    first = next(iter(parts))
    queue = waiting.get((*where, first))
    while queue:
        at = queue[0]
        if first in held[at][0]:
            queue.popleft()
            continue
        if parts.keys() & held[at][0].keys():
            return None
        queue.popleft()
        return at
    return None


def _scalar_id(value: Any) -> bool:
    """Whether ``value`` names a flow or an index: a number or non-empty text, never a bool."""
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (isinstance(value, str) and bool(value.strip()))


def _header(headers: Any, name: str) -> str:
    """The value of the header ``name`` (any case), held as a mapping or ``Name: value`` lines."""
    wanted = name.lower()
    if isinstance(headers, dict):
        if headers.get(name) not in (None, ""):
            return str(headers[name])
        for key, value in headers.items():
            if str(key).lower() == wanted and value not in (None, ""):
                return str(value)
        return ""
    for line in headers if isinstance(headers, list) else []:
        if isinstance(line, str) and ":" in line:
            key, _, value = line.partition(":")
            if key.strip().lower() == wanted and value.strip():
                return value.strip()
    return ""


def _status(value: Any) -> Any:
    """An HTTP status as the answer gives it, a status written as its digits read as its number."""
    if isinstance(value, str) and value.strip().isascii() and value.strip().isdigit():
        with suppress(ValueError):  # more digits than a number is read from
            return int(value.strip())
    return value


def _keep_task_block(
    channels: dict[str, Any],
    name: str,
    task: str,
    value: Any,
    labels: Mapping[str, Any] | None = None,
) -> None:
    """One task report's block, kept whole in the channel ``name`` as one row naming its task.

    The block is held by reference, as the task report holds it (``rows``):
    nothing of it is copied or wrapped, so a block costs one small row
    whatever its size. ``labels`` join the task on the row, each item of the
    block read with them. Nothing with no value is kept.
    """
    if value in (None, "", [], {}):
        return
    channels.setdefault(name, []).append({TASK_KEY: task, **(labels or {}), TASK_ROWS_KEY: value})


TRIAGE_NORMALISER_FILLS: frozenset[str] = frozenset(
    {
        "processes",
        "signatures",
        "dropped_files",
        "network.tcp",
        "network.udp",
        "network.hosts",
        "network.dns",
        "network.domains",
        "network.http",
        "extracted",
        # The task reports' blocks with no place of their own.
        "channels",
    }
)


# The parts of a task report this reader takes rows from, each with the kind of
# value it is and the list fields only it fills.
_TRIAGE_FLOW_FILLS: tuple[str, ...] = ("network.tcp", "network.udp", "network.hosts")
_TRIAGE_REQUEST_FILLS: tuple[str, ...] = ("network.dns", "network.domains", "network.http")
_TRIAGE_TASK_PARTS: tuple[tuple[str, type, tuple[str, ...]], ...] = (
    ("processes", list, ("processes",)),
    ("dumped", list, ("dropped_files",)),
    ("network", dict, (*_TRIAGE_FLOW_FILLS, *_TRIAGE_REQUEST_FILLS)),
    ("network.flows", list, _TRIAGE_FLOW_FILLS),
    ("network.requests", list, _TRIAGE_REQUEST_FILLS),
    ("extracted", list, ("extracted",)),
)
# The same of the overview.
_TRIAGE_OVERVIEW_PARTS: tuple[tuple[str, type, tuple[str, ...]], ...] = (
    ("signatures", list, ("signatures",)),
    ("extracted", list, ("extracted",)),
)
# The lists whose rows that are no object are counted, not only left out.
_TRIAGE_COUNTED_LISTS: frozenset[str] = frozenset({"signatures", "extracted"})


def _triage_unread_parts(
    body: dict[str, Any], parts: tuple[tuple[str, type, tuple[str, ...]], ...], of: str
) -> Iterator[tuple[dict[str, str], tuple[str, ...]]]:
    """What of ``body``'s ``parts`` was not read, one record each, and what it would have filled.

    A part that holds another kind of value than its own, and the rows of a
    counted list (:data:`_TRIAGE_COUNTED_LISTS`) that are no object. A part
    or a row that is missing, or holds nothing, is none. ``of`` names the body.
    """
    for path, kind, fields in parts:
        *above, name = path.split(".")
        block = body.get(above[0]) if above else body
        value = block.get(name) if isinstance(block, dict) else None
        if value is None:
            continue
        artefact = f"{name} of {of}"
        if not isinstance(value, kind):
            said = f"{artefact} not read: the report holds another kind of value in its place"
        elif name in _TRIAGE_COUNTED_LISTS:
            held = [row for row in _list(value) if row is not None]
            lost = len(held) - len(_rows(held))
            if not lost:
                continue
            said = f"{artefact}: {lost} of {len(held)} rows not read (not an object)"
        else:
            continue
        yield {"artefact": artefact, "reason": said, "statement": said}, fields


def name_unavailable(report: SandboxReport, fields: Iterable[str]) -> None:
    """Name each of the list ``fields`` that ``report`` holds no row of unavailable, once.

    What would have filled it was not read, so whether there was any is not known.
    """
    names = sorted({name.rsplit(".", 1)[-1] for name in frozenset(fields) - report_fills(report)})
    new = [name for name in names if name not in report.unavailable]
    report.unavailable = [*report.unavailable, *new]


# On a host row: the sandbox lists the address as contacted, and no flow it
# states reaches it, so neither the process nor whose traffic it was is known.
HOST_WITHOUT_FLOW_KEY = "listed_without_flow"
HOSTS_WITHOUT_FLOW_STATEMENT = (
    f"a host marked {HOST_WITHOUT_FLOW_KEY} is one the sandbox lists as contacted while no flow "
    "it states reaches it: which process did is not stated, so it is not shown to be the "
    "sample's traffic"
)
# The tasks whose list names such a host.
HOST_TASKS_KEY = "tasks"


def _host_listed(row: dict[str, Any], facts: Any, task: str) -> None:
    """Add to a host's ``row`` that ``task`` lists it as contacted.

    With the AS and the country the list states (``facts``); one a flow to the
    address states already is kept. The AS number is kept without its ``AS``,
    as every reader of a host row writes it before it.
    """
    stated = facts if isinstance(facts, dict) else {}
    for key, name in (("asn", "asn"), ("cc", "country_name")):
        if _scalar_id(stated.get(key)):
            row.setdefault(name, re.sub(r"^AS(?=\d)", "", str(stated[key]).strip()))
    row.setdefault(HOST_TASKS_KEY, []).append(task)


def _hosts_marked(hosts: dict[str, dict[str, Any]], reached: set[str]) -> list[dict[str, Any]]:
    """The rows of ``hosts``, those of an address no flow reaches with their mark and tasks.

    ``hosts`` by address, ``reached`` the address of every flow the sandbox
    states, whatever its protocol; the mark is :data:`HOST_WITHOUT_FLOW_KEY`.
    """
    return [
        {k: v for k, v in row.items() if k != HOST_TASKS_KEY}
        if address in reached
        else {**row, HOST_WITHOUT_FLOW_KEY: True}
        for address, row in hosts.items()
    ]


def triage_overview_to_sandbox_report(
    overview: dict[str, Any],
    *,
    provider: str,
    source_format: str,
    task_reports: dict[str, dict[str, Any]] | None = None,
    task_id: str = "",
) -> SandboxReport:
    """Map a Triage overview (plus its behavioural task reports) onto the model.

    ``provider`` and ``source_format`` are the sandbox provider and the id of
    the registered reader that read it, which the report records; neither is
    assumed.

    Triage reports what it observed, not every API call: there is no per-call
    log, no apistats, no registry timeline, no generic-event stream and (for a
    file sample) no screenshot. Those five sections are listed in
    ``unavailable`` rather than left empty and silent, because an empty
    dynamic section reads exactly like a clean sample — and the report
    renderers say so out loud.

    Every other channel a consumer reads is populated straight from the
    fixture shape confirmed against Triage's "Dynamic Report" docs page on
    2026-09-04: each task's ``network.flows`` (tcp/udp, split by ``proto``,
    plus a synthesised ``network.hosts`` row per destination carrying that
    flow's ASN/country, and one per address the task lists as contacted
    (``network.ips``), marked :data:`HOST_WITHOUT_FLOW_KEY` where no flow
    reaches it) and ``network.requests`` (DNS and HTTP exchanges,
    each part read under every name the task report writes it under,
    :data:`_TRIAGE_REQUEST_PARTS`; a row with no part read is kept whole in a
    channel of its kind, :data:`TRIAGE_UNREAD_REQUESTS_CHANNEL`, and so is an
    HTTP request whose address cannot be read,
    :data:`TRIAGE_UNREAD_URLS_CHANNEL`), and each
    task's ``dumped`` files for ``dropped_files``. Every one of these
    is mapped into the *consumer* shape (``network.dns`` rows as
    ``{request, type, answers: [{data}]}``, ``network.tcp``/``udp`` rows as
    ``{dst, dport}``) rather than passed through in Triage's own shape, so
    ``network_extractor``/``network_parser`` read real domains and IPs
    instead of rendering ``N/A`` for fields they don't recognise.

    ``TriageSandboxProvider`` is imported here, inside the function body rather
    than at module scope, because it is the one caller: the provider module
    imports this function at import time, so a module-level import back would
    be circular. By the time anything actually calls this function, both
    modules have finished loading regardless of which one a caller reached
    first.
    """
    from malspark.providers.sandbox.triage import TriageSandboxProvider, task_report_name
    from malspark.reporting.ledger_projection import address_key

    sample_field, analysis_field = overview.get("sample"), overview.get("analysis")
    sample = sample_field if isinstance(sample_field, dict) else {}
    analysis = analysis_field if isinstance(analysis_field, dict) else {}
    processes: list[SandboxProcess] = []
    dropped_files: list[dict[str, Any]] = []
    network = SandboxNetwork()
    # Each host by its address in one spelling, and the addresses a flow reaches.
    hosts_by_ip: dict[str, dict[str, Any]] = {}
    reached: set[str] = set()
    # Whether any behavioural task report was read: without one, the report is
    # the overview's alone, and says so (``read_from``).
    tasks_read = 0
    extracted = _rows(overview.get("extracted"))
    channels: dict[str, Any] = {}
    unread_parts: list[dict[str, str]] = []
    unread_fields: set[str] = set()
    for record, fields in _triage_unread_parts(overview, _TRIAGE_OVERVIEW_PARTS, "the overview"):
        unread_parts.append(record)
        unread_fields.update(fields)
    for task_name, task in (task_reports or {}).items():
        if not isinstance(task, dict):
            continue
        tasks_read += 1
        of = task_report_name(str(task_name))
        for record, fields in _triage_unread_parts(task, _TRIAGE_TASK_PARTS, of):
            unread_parts.append(record)
            unread_fields.update(fields)
        # The task report's blocks with no place of their own (its signatures
        # with their per-process indicators, the task, the errors, ...), kept
        # whole as ``task.<block>`` channels, each row naming its task; what
        # it extracted joins the overview's.
        for block, value in task.items():
            if block == "extracted":
                # Each row as the task lists it, by reference: a row the
                # overview lists too is kept twice rather than compared with
                # every row before it.
                extracted.extend(_rows(value))
            elif block not in _TRIAGE_TASK_READ:
                _keep_task_block(channels, f"task.{block}", str(task_name), value)
        lineage = _sample_process_tree(task, sample)
        for proc, in_tree in zip(_rows(task.get("processes")), lineage.stated, strict=True):
            pid_key = "procid" if proc.get("procid") else "pid"
            ppid_key = "procid_parent" if proc.get("procid_parent") else "ppid"
            name_key = "image" if proc.get("image") else "name"
            read = {pid_key, ppid_key, name_key, "cmd", "started", SAMPLE_TREE_KEY}
            processes.append(
                SandboxProcess(
                    pid=_int(proc.get(pid_key)),
                    ppid=_int(proc.get(ppid_key)),
                    name=str(proc.get(name_key) or ""),
                    command_line=str(proc.get("cmd") or ""),
                    first_seen=str(proc.get("started") or ""),
                    calls=[],
                    # What the task report says of the process beyond those
                    # (the guest's own pid and parent, its ``orig`` flag, when
                    # it ended), under its own names, the task that lists it,
                    # whose process ids are its own, and whether it is in the
                    # sample's process tree, where the report says.
                    extra={
                        **{k: v for k, v in proc.items() if k not in read},
                        PROCESS_TASK_KEY: str(task_name),
                        **({} if in_tree is None else {SAMPLE_TREE_KEY: in_tree}),
                    },
                )
            )
        dumped_field = task.get("dumped")
        # Each row names its task, whose process ids its writer is read by.
        dropped_files.extend(
            {**row, PROCESS_TASK_KEY: str(task_name)} for row in _rows(dumped_field)
        )

        net_field = task.get("network")
        net = net_field if isinstance(net_field, dict) else {}
        for block, value in net.items():
            if block not in ("flows", "requests"):
                _keep_task_block(channels, f"task.network.{block}", str(task_name), value)

        ips = net.get("ips")
        listed = ips if isinstance(ips, dict) else {}

        # Each flow's process facts by its id, which an HTTP request riding on
        # it takes; every flow of an id the task lists twice is kept. What an
        # id's flows give a request is worked out once per id (``id_made``),
        # each request taking a copy of that bounded result.
        flow_process: dict[str, list[dict[str, Any]]] = {}
        id_made: dict[str, dict[str, Any]] = {}
        for flow in _rows(net.get("flows")):
            if _scalar_id(flow.get("id")):
                attribution = _flow_attribution(flow, lineage)
                flow_process.setdefault(_flow_id(flow["id"]), []).append(
                    {k: attribution[k] for k in TRAFFIC_PROCESS_KEYS if k in attribution}
                )
        for flow in _rows(net.get("flows")):
            proto = str(flow.get("proto") or "").lower()
            dst_host, dst_port = _split_host_port(str(flow.get("dst") or ""))
            if not dst_host:
                continue
            row: dict[str, Any] = {"dst": dst_host, "dport": dst_port}
            row.update(_flow_attribution(flow, lineage))
            row[PROCESS_TASK_KEY] = str(task_name)
            # The flow's other fields (its source, times, bytes, protocols,
            # the name and TLS facts the sandbox recorded), under their own names.
            flow_extra = {k: v for k, v in flow.items() if k not in _TRIAGE_FLOW_READ}
            if flow_extra:
                row["extra"] = flow_extra
            if proto == "tcp":
                network.tcp.append(row)
            elif proto == "udp":
                network.udp.append(row)
            host = address_key(dst_host)
            reached.add(host)
            host_row = hosts_by_ip.setdefault(host, {"ip": dst_host})
            as_num, as_org = flow.get("as_num"), flow.get("as_org")
            if as_num or as_org:
                host_row["asn"] = " ".join(str(x) for x in (as_num, as_org) if x)
            if flow.get("country"):
                host_row["country_name"] = str(flow["country"])

        for address, facts in listed.items():
            if _names_an_address(str(address)):
                written = _split_host_port(str(address))[0]
                host_row = hosts_by_ip.setdefault(address_key(written), {"ip": written})
                _host_listed(host_row, facts, str(task_name))

        exchanges, unread = _triage_exchanges(_rows(net.get("requests")))
        unread_kinds: dict[str, list[dict[str, Any]]] = {}
        folded: set[str] = set()
        for req in unread:
            kind = next((str(k) for k, v in req.items() if isinstance(v, dict)), "")
            if kind and kind not in unread_kinds:
                named = len(unread_kinds) - ("" in unread_kinds)
                if (
                    kind in folded
                    or named >= TRIAGE_UNREAD_KINDS
                    or len(kind) > TRIAGE_UNREAD_KIND_NAME
                ):
                    folded.add(kind)
                    kind = ""
            unread_kinds.setdefault(kind, []).append(req)
        for kind, kept in unread_kinds.items():
            channel = TRIAGE_UNREAD_REQUESTS_CHANNEL + (f".{kind}" if kind else "")
            labels = {TRIAGE_UNREAD_KINDS_FOLDED_KEY: len(folded)} if folded and not kind else {}
            _keep_task_block(channels, channel, str(task_name), kept, labels)

        unread_urls: list[dict[str, Any]] = []
        for parts, req_extra in exchanges:
            domain_req = parts.get(_DNS_QUESTION)
            domain_resp = parts.get(_DNS_ANSWER)
            web_req = parts.get(_HTTP_REQUEST)
            web_resp = parts.get(_HTTP_RESPONSE)
            # ``req_extra``: the exchange's own fields beside its parts (the flow
            # it rode on, its index, its time), kept on each row it gives. The
            # request names no process: an HTTP request takes the process facts
            # of the flow it rode on, in its own task (``made``). A DNS request
            # takes none: its flow is the guest's resolver, never the program
            # that asked.
            ridden = req_extra.get("flow")
            made: dict[str, Any] = {}
            if web_req is not None and _scalar_id(ridden):
                flow_key = _flow_id(ridden)
                if flow_key not in id_made:
                    id_made[flow_key] = _request_process(flow_process.get(flow_key), str(task_name))
                made = _copied(id_made[flow_key])

            if domain_req is not None:
                answers = [
                    {"data": str(a["value"])}
                    for a in _rows((domain_resp or {}).get("answers"))
                    if a.get("value")
                ]
                # The request in the structural form
                # (``SandboxDnsRequest``): the document's chokepoint writes its
                # rows, its answers and other fields once, and links its names.
                questions = [
                    q for q in _rows(domain_req.get("questions")) if str(q.get("name") or "")
                ]
                if len(questions) > 1:
                    # Several questions: each answer keeps the name it answers
                    # and its type, so each question is given the answers for
                    # its own name and its alias chain (``DnsAnswers``).
                    answers = [
                        {
                            "data": str(a["value"]),
                            **({"name": str(a["name"])} if a.get("name") else {}),
                            **({"type": str(a["type"])} if a.get("type") else {}),
                        }
                        for a in _rows((domain_resp or {}).get("answers"))
                        if a.get("value")
                    ]
                if questions:
                    network.dns_requests.append(
                        SandboxDnsRequest(
                            questions=[
                                {
                                    "request": str(q.get("name") or ""),
                                    "type": str(q.get("type") or ""),
                                }
                                for q in questions
                            ],
                            answers=answers,
                            extra=dict(req_extra),
                        )
                    )
                network.domains.extend(str(q.get("name") or "") for q in questions)

            parsed_url = _read_url(web_req.get("url")) if web_req is not None else None
            if web_req is not None and parsed_url is None:
                # The request is kept whole beside the ones read, and counted
                # by its channel's rows.
                unread_urls.append(
                    {
                        **req_extra,
                        "http_request": web_req,
                        **({"http_response": web_resp} if web_resp is not None else {}),
                    }
                )
            elif web_req is not None and parsed_url is not None:
                http_row: dict[str, Any] = {
                    "host": parsed_url.hostname or "",
                    "uri": parsed_url.path or "/",
                    "method": str(web_req.get("method") or ""),
                    "status": _status((web_resp or {}).get("status")),
                    "port": parsed_url.port,
                    "encrypted": parsed_url.scheme == "https",
                    "user_agent": _header(web_req.get("headers"), "User-Agent"),
                    **made,
                }
                # The whole request and answer beyond those fields (the URL with
                # its query, every header, the answer's own fields).
                http_extra: dict[str, Any] = dict(req_extra)
                request_rest = {k: v for k, v in web_req.items() if k != "method"}
                if request_rest:
                    http_extra["request"] = request_rest
                response_rest = {k: v for k, v in (web_resp or {}).items() if k != "status"}
                if response_rest:
                    http_extra["response"] = response_rest
                if http_extra:
                    http_row["extra"] = http_extra
                network.http.append(http_row)
        _keep_task_block(channels, TRIAGE_UNREAD_URLS_CHANNEL, str(task_name), unread_urls)
    network.hosts = _hosts_marked(hosts_by_ip, reached)

    report = SandboxReport(
        provider=provider,
        source_format=source_format,
        task_id=str(task_id or sample.get("id") or ""),
        target=SandboxTarget(
            sha256=str(sample.get("sha256") or ""),
            md5=str(sample.get("md5") or ""),
            name=str(sample.get("target") or ""),
            file_type=str(sample.get("kind") or ""),
            mime_type=str(sample.get("kind") or ""),
            size=_int(sample.get("size")),
            sha1=str(sample.get("sha1") or ""),
            sha512=str(sample.get("sha512") or ""),
            ssdeep=str(sample.get("ssdeep") or ""),
        ),
        processes=processes,
        apistats={},
        generic_events=[],
        signatures=[
            SandboxSignatureRow(
                name=str(s.get("name") or ""),
                description=str(s.get("desc") or s.get("name") or ""),
                # The vendor's scale starts at 1: no score, or 0, is no severity.
                severity=_int(s.get("score")) or None,
                marks=_marks(s.get("indicators")),
                ttp_tags=_as_str_list(s.get("ttp")),
                pids=_triage_indicator_pids(s.get("indicators")),
                extra={k: v for k, v in s.items() if k not in _TRIAGE_SIGNATURE_READ},
            )
            for s in _rows(overview.get("signatures"))
        ],
        # The configurations, droppers and credentials Triage extracted, as
        # its overview and its task reports list them.
        extracted=extracted,
        channels=channels,
        # The overview's other blocks (the analysis tags, the task list, the
        # per-target summaries, the report version), under their own names.
        extras={k: v for k, v in overview.items() if k not in _TRIAGE_OVERVIEW_READ},
        network=network,
        dropped_files=dropped_files,
        registry=[],
        screenshots=[],
        cti={
            "family": _as_str_list(analysis.get("family")),
            "score": analysis.get("score"),
            **_triage_judged_by(overview, task_reports or {}),
        },
        unavailable=list(TriageSandboxProvider.UNAVAILABLE),
        run_limit_seconds=_triage_run_limit(overview),
        read_from=READ_FROM_TASKS if tasks_read else READ_FROM_OVERVIEW,
        raw=overview,
        unread=unread_parts,
    )
    name_unavailable(report, unread_fields)
    return report


def _triage_judged_by(
    overview: dict[str, Any], task_reports: Mapping[str, Any]
) -> dict[str, dict[str, list[str]]]:
    """Which tasks the overview's score and family come from (:data:`CTI_TASKS_KEY`).

    The score's are the tasks stating that same score. The family's are those
    that state the family themselves, whose report does, or that an item
    extracted with it names. ``{}`` where the overview states neither, or
    lists no task.
    """
    analysis = overview.get("analysis")
    analysis = analysis if isinstance(analysis, dict) else {}
    listed = overview.get("tasks")
    rows = (
        [{"name": name, **row} for name, row in listed.items() if isinstance(row, dict)]
        if isinstance(listed, dict)
        else _rows(listed)
    )
    kinds = {str(row.get("name") or ""): str(row.get("kind") or "") for row in rows}
    kinds.pop("", None)
    if not kinds:
        return {}
    out: dict[str, list[str]] = {}

    def _named(names: Iterable[str]) -> list[str]:
        held = set(names)
        return [f"{n} ({kind})" if kind else n for n, kind in kinds.items() if n in held]

    score = analysis.get("score")
    if _scalar_id(score) or isinstance(score, float):
        out["score"] = _named(str(row.get("name")) for row in rows if row.get("score") == score)
    families = {name.lower() for name in _as_str_list(analysis.get("family"))}
    if families:

        def _names_it(row: Any) -> bool:
            stated = row.get("family") if isinstance(row, dict) else None
            return any(name.lower() in families for name in _as_str_list(stated))

        makers = [str(row.get("name")) for row in rows if _names_it(row)]
        for name, task in task_reports.items():
            if isinstance(task, dict) and _names_it(task.get("analysis")):
                makers.append(str(name))
        for item in _rows(overview.get("extracted")):
            if _names_it(item.get("config")) or _names_it(item):
                makers.extend(_as_str_list(item.get("tasks")))
        out["family"] = _named(makers)
    return {CTI_TASKS_KEY: out} if out else {}


def _triage_indicator_pids(indicators: Any) -> list[str]:
    """The processes a Triage signature's indicators were seen in, once each, in order.

    Each indicator's process is read under the field its process is listed by
    (``procid``, else ``pid``), the same choice the reader makes for the
    process itself, so a pid here names a process of the report's own list.
    """
    out: dict[str, None] = {}
    for indicator in indicators if isinstance(indicators, list) else []:
        if not isinstance(indicator, dict):
            continue
        key = "procid" if indicator.get("procid") else "pid"
        pid = pid_of(indicator.get(key))
        if pid:
            out[pid] = None
    return list(out)


def _triage_run_limit(overview: dict[str, Any]) -> int | None:
    """The run-time limit Triage set for the task: its behavioural tasks' ``timeout``.

    The overview lists each task with the run-time limit it was given, not how
    long it ran. ``None`` when no behavioural task carries one, or when two
    carry different ones: one figure for the run would then be a figure the
    report does not state.
    """
    tasks = overview.get("tasks")
    rows = list(tasks.values()) if isinstance(tasks, dict) else tasks
    seen: set[int] = set()
    for task in rows if isinstance(rows, list) else []:
        if not isinstance(task, dict) or str(task.get("kind") or "") != "behavioral":
            continue
        value = task.get("timeout")
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            seen.add(value)
    return seen.pop() if len(seen) == 1 else None
