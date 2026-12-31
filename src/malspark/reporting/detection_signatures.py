"""Template-based detection signature generator (YARA / Sigma / Suricata).

The deterministic ``MalwareReport`` exposes every IOC the pipeline saw:
hashes, the imports the pack's technique rules matched, registry mods,
network endpoints, persistence mechanisms. This module pivots those IOCs into
draft detection rules that SOC teams can paste straight into their tooling.

Three rules at most are produced per report — one per format. Each format
is skipped when the relevant evidence is absent (no network IOCs → no
Suricata rule). Rules are validated when feasible:

  - YARA:    ``yara.compile()`` when ``yara-python`` is installed.
  - Sigma:   ``yaml.safe_load`` parse + minimum-key check.
  - Suricata: textual sanity check (``alert PROTO ...; sid:N; msg:"...";``).

A format with no draft says why where the drafts are listed
(:func:`drafts_not_built`), so a missing Sigma rule, or a Suricata draft whose
every value was refused, is never silent.

Validation failure does NOT drop the rule body — it sets
``DetectionRule.compile_error`` so the operator can edit and re-validate.

A YARA draft that compiles is then checked against the sample it was drafted
from (:class:`OwnSample`), through a probe ruleset written from the same
declarations, and its record says whether it matched, by which clause, where
each of its strings was found, or why it was not checked. A draft that does not
match its own sample is kept and said to be one.
"""

from __future__ import annotations

import errno
import hashlib
import ipaddress
import os
import re
import stat
import time
import unicodedata
import uuid
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any, NamedTuple
from urllib.parse import urlsplit

import yaml

from malspark.core import ctype_locale
from malspark.core.logger import logger
from malspark.reporting.dedupe import (
    CURRENT_CONTROL_SET,
    REGISTRY_KINDS,
    full_hive,
    hive_names,
    printed_signatures,
    registry_record,
    selected_control_set,
    split_at_control_set,
)
from malspark.reporting.extracted_record import EXTRACTED_SOURCE
from malspark.reporting.file_acts import (
    NOT_IN_THE_FILE,
    counted_reasons,
    file_record,
    never_matched_on,
    seen_only_in_a_detonation,
)
from malspark.reporting.models import (
    DetectionRule,
    DraftNotBuilt,
    MalwareReport,
    NetworkDomain,
    NetworkIP,
    NetworkURL,
    ObservedIn,
    PersistenceMechanism,
    RegistryMod,
    RuleClause,
    SampleString,
    SandboxSignature,
    ValueLeftOut,
)
from malspark.reporting.own_texts import OwnText, usable_texts
from malspark.reporting.recorded_events import (
    NO_RUN,
    WITHOUT_EVENT,
    Basis,
    RunEvents,
    Standing,
    without_event_words,
)
from malspark.reporting.report_shape import RULE_BODIES, shape_of
from malspark.utils.marked_cut import marked_cut

# yara-python is an optional dependency (C extension). When absent we still
# build the rule body — only the compile-time validation is skipped.
try:
    import yara  # type: ignore[import-untyped]

    _YARA_AVAILABLE = True
except ImportError:
    yara = None  # type: ignore[assignment]
    _YARA_AVAILABLE = False


# How many strings one drafted YARA rule matches on, and how many indicators of
# each kind one Suricata draft writes rules for: the shape of a rule a reviewer
# can read and deploy, not a cut of the evidence. A draft that leaves any
# published indicator out says so in a comment of its own, and the IOC table
# (and the JSON report) carries every one.
_MAX_YARA_STRINGS = 25
_MAX_SURICATA_RULES = 12
LEFT_OUT_COMMENT = (
    "{rest} more published {what} are not in this draft; the report's IOC table carries every one."
)
# Each file name a draft does not match on, counted by why (``file_acts``).
FILES_LEFT_OUT = "File names left out: {counted}."
# Each other value a Sigma or Suricata draft does not match on, counted by why
# (``recorded_events``).
EVENTS_LEFT_OUT = "Values left out: {counted}."
# The YARA draft's closing comment on the addresses only the sandbox's own
# extraction states that the file does not hold.
EXTRACTED_LEFT_OUT = (
    "Addresses the sandbox extracted left out: {n} found nowhere in the sample's bytes."
)
_EXTRACTED_NOT_HELD = "extracted by the sandbox and found nowhere in the sample's bytes"
# Every other published value the file does not hold, and one that stands inside
# another string of the draft: a file with the longer one holds both.
VALUES_LEFT_OUT = "Published values left out: {counted}."
_NOT_HELD = "found nowhere in the sample's bytes"
_INSIDE_ANOTHER = "standing inside another string of this draft"
_HOLDS_ANOTHER = "holding another string of this draft"
# The texts of the program's own functions a draft matches on (``own_texts``):
# the longest, and the fewest that make a group, of which a file must then hold
# three. A draft that leaves any out
# for what it holds says how many.
_MAX_OWN_TEXTS = 20
_LEAST_OWN_TEXTS = 9
OWN_TEXTS_LEFT_OUT = "Texts of the program's own functions left out: {counted}."
# Said in a draft made after a scan took names out, where its own scan gave no answer.
FIRST_SCAN_STANDS = (
    "The scan of this draft gave no answer: {why}. Its check states what the scan before it found."
)
# How many of the values the sample stores (``report.code_constants``) one
# draft matches on: a decoder's seeds (``$dN``), and the name hashes
# (``$hN``) that count only beside them. A name hash is how a program
# finds its imports, which programs resolving by the same public algorithm
# share; a seed with no hash beside it is four bytes. So the stored group holds
# only with every seed and enough hashes, and a run with no seed, or fewer than
# two hashes, drafts none. A value its answer's own figures do not hold
# (``code_constants.held``: a seed fewer than two results state, a hash its
# algorithm's count of matches leaves at chance, a hash read back from a stored
# report, which does not keep its answer's figures) is not drafted either. A draft
# that leaves any value out says how many, and why where a test or the group
# left it out; the report's JSON carries every one.
_MAX_YARA_SEEDS = 4
_MAX_YARA_HASHES = 12
_LEAST_HASHES = 2
STORED_LEFT_OUT_COMMENT = (
    "{rest} stored value{s} the run read {are} not in this draft{why}; the report's JSON "
    "(code_constants) carries every one."
)
NO_STORED_GROUP_NO_SEED = "no decoder seed was read, and a name hash alone is no match"
NO_STORED_GROUP_FEW_HASHES = "a decoder seed counts only beside two name hashes"
# Why values its answer's own figures do not hold are not drafted (T-872), and
# why the held ones are not either when the group no longer stands. A hash's
# reason says what was computed: its answer's figures and the bound, the chance
# being the Poisson tail times the algorithms tried (``chance_of_matches``).
STORED_SEEDS_NOT_HELD = "{n} read as a seed by fewer than {least} results of {its} answer"
STORED_HASHES_NOT_HELD = (
    "{n} read as {what} under an algorithm whose count of matched values {its} answer's own "
    "figures do not put under a chance of {bound} (the Poisson tail times the algorithms tried)"
)
STORED_HASHES_READ_BACK = (
    "{n} read as {what} and read back from a stored report, which does not keep {its} "
    "answer's figures"
)
NO_STORED_GROUP_NO_HELD_SEED = "a name hash alone is no match"
STORED_PAST_ROOM = "{n} past the draft's room"
_SAFE_RULE_NAME_RE = re.compile(r"[^A-Za-z0-9_]+")
# The draft's closing comment on the stored values it leaves out, as
# ``StoredSelection.comment`` writes it from :data:`STORED_LEFT_OUT_COMMENT`.
_STORED_LEFT_OUT_LINE = re.compile(
    "^// "
    + re.escape(STORED_LEFT_OUT_COMMENT)
    .replace(re.escape("{rest}"), r"(?P<rest>\d+)")
    .replace(re.escape("{s}"), "s?")
    .replace(re.escape("{are}"), "(?:are|is)")
    .replace(re.escape("{why}"), r"(?: \((?P<why>.*)\))?")
    + "$",
    re.MULTILINE,
)


@dataclass(frozen=True)
class OwnSample:
    """The sample a drafted YARA rule is checked against, and the budget of that check.

    ``path`` is the file the run analysed: the engine maps it read-only where
    it lies, and it is never copied. ``budget_seconds`` is the operator's wall
    clock for the check (``core.reporting.detection_rule_check_seconds``), ``None`` when it
    could not be read, and then the rule is not checked rather than run
    unbounded. ``on_open`` is called once, just before the engine is handed
    the file, so the run can say where the sample's bytes were read
    (``analysis.isolation``). ``spent_seconds`` is what an earlier scan of the
    same check took of the budget.
    """

    path: str | None
    budget_seconds: int | None
    on_open: Callable[[], None] | None = field(default=None, compare=False)
    spent_seconds: float = 0.0


# Why a drafted YARA rule was not checked against its sample, said on the rule.
# None of them names a path.
NOT_CHECKED_NO_ENGINE = "yara-python is not installed"
NOT_CHECKED_UNCOMPILED = "the rule did not compile"
NOT_CHECKED_NO_SAMPLE = "no sample was handed to the rule drafter"
NOT_CHECKED_NO_PATH = "the run recorded no path for the sample"
NOT_CHECKED_NO_BUDGET = (
    "the check's budget (core.reporting.detection_rule_check_seconds) could not be read"
)
NOT_CHECKED_UNREAD = "the sample could not be read ({why})"
NOT_CHECKED_PROBE = "the check's probe rules did not compile ({why})"
NOT_CHECKED_TIMED_OUT = (
    "the scan ran past its budget of {seconds} s (core.reporting.detection_rule_check_seconds)"
)
NOT_CHECKED_NO_TIME = (
    "less than a second was left of the check's budget of {seconds} s "
    "(core.reporting.detection_rule_check_seconds)"
)
NOT_CHECKED_REFUSED = "the engine could not scan the sample ({why})"
NOT_CHECKED_NO_ANSWER = "the engine gave no answer for the rule"
# The engine's two refusals that name the file it was handed, said without it.
_ENGINE_FILE_REFUSALS = {
    "could not open file": "the engine could not open it",
    "could not map file": "the engine could not map it into memory",
}

# The modifiers every drafted string carries, in the draft and in its probe alike.
_YARA_STRING_MODIFIERS = "ascii wide nocase"
# The probe ruleset's rule names: one per drafted string, one per value asked for
# beside them, one per clause of the draft's condition and one for the whole
# condition. Lower case and prefixed, none is a YARA keyword, and none can be a
# drafted rule's name, which always begins ``Malspark_AutoGen_``.
_PROBE_STRING = "probe_string_"
_PROBE_ASKED = "probe_asked_"
_PROBE_PART = "probe_part_"
_PROBE_WHOLE = "probe_whole"


@dataclass(frozen=True)
class _YaraSources:
    """A drafted YARA rule and the probe ruleset its check scans, from one set of declarations.

    ``draft`` is the rule the report publishes. ``probe`` declares each of the
    draft's strings, with the same text and modifiers, as a rule of its own
    whose condition is that string alone (``string_rules``, in the draft's
    order), then one reporter rule per clause of the draft's condition
    (``parts``, in the draft's order) and one for the whole condition over
    those parts. The engine answers the draft's question and says which clause
    held; and a string its rule names alone stops at its first match in the
    engine's fast mode, where the draft's ``N of them`` lists every match up to
    the engine's own limit of a million per string. ``asked_rules`` are such
    rules of values the draft does not declare: no clause reads them.
    """

    draft: str
    probe: str
    string_rules: tuple[str, ...]
    parts: tuple[RuleClause, ...]
    asked_rules: tuple[str, ...] = ()


@dataclass(frozen=True)
class _SampleCheck:
    """A drafted rule checked against its own sample: the four fields its record carries.

    ``asked`` is where each value asked for beside the draft was first found, and
    ``opens`` the first bytes that stand there.
    """

    matches: bool | None = None
    matched_by: list[RuleClause] | None = None
    strings: list[SampleString] | None = None
    not_checked: str | None = None
    asked: tuple[int | None, ...] = ()
    opens: tuple[bytes, ...] = ()


@dataclass(frozen=True)
class _DraftedText:
    """A text of the program's own functions as a draft declares it: in the encoding it stands
    in in the file, and where; ``wide`` is ``None`` before the file was asked."""

    own: OwnText
    wide: bool | None = None
    offset: int | None = None

    @property
    def declared(self) -> str:
        return _yara_own_text(self.own.matched, self.wide)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def build_detection_rules(
    report: MalwareReport, sample: OwnSample | None = None
) -> list[DetectionRule]:
    """Return the YARA / Sigma / Suricata rules derivable from ``report``.

    Each format may return ``None`` (no usable evidence); the orchestrator
    silently filters them out. The list ordering is stable: YARA, Sigma,
    Suricata. Callers can rely on ``DetectionRule.kind`` for dispatch.

    Per-format gates:

    * **YARA** is hash-anchored (sha256 condition) so it's platform-neutral
      and always safe to ship. The rule name still gets de-familied when
      the family is ungrounded.
    * **Sigma** is platform-shaped (logsource.product, event fields). One
      run produced ``Malspark_AutoGen_Sigma_rat`` — a Windows
      event-log schema attached to a sample whose family was an LLM
      hallucination. We refuse Sigma generation when EITHER the family is
      ungrounded OR the sample platform is unknown.
    * **Suricata** is network-fokus; the rule body fires on PCAP IOCs
      regardless of host OS, so it's safe to ship.

    Every value a draft matches on is one this run **publishes**: a row of the
    report's IOC table the one publish rule answered ``yes`` for, which is what
    the STIX export and ``/iocs`` carry. A Benign verdict publishes no
    malicious indicator, so it gets no draft at all, and the report says so.
    Twenty ``trojan-activity`` rules were drafted for a signed benign tool —
    certificate hosts, the vendor's home page and a version number read as an
    address — because the drafts read every row the string sweep produced.
    The YARA draft matches on two things more: the values the sample stores in
    its own bytes that the run's tools read as a decoder's seed or a
    name hash (``report.code_constants``), and the texts only the program's own
    functions refer to (``reporting.own_texts``). They are no indicator and
    are published nowhere; they are what the file itself holds where it keeps
    the published values encoded.

    ``sample`` is the file the YARA draft is run against once it compiles
    (:func:`_run_on_sample`). Without one the draft says it was not run, and why.
    """
    if is_benign(report):
        logger.info("detection_signatures: the verdict is Benign; no draft rule is generated.")
        return []
    sigma_skip = _sigma_gate_reason(report)
    yara_skip = _yara_gate_reason(report)
    if sigma_skip:
        logger.info("detection_signatures: Sigma gate refused generation — %s.", sigma_skip)
    if yara_skip:
        logger.info("detection_signatures: YARA gate refused generation — %s.", yara_skip)

    rules: list[DetectionRule] = []
    builders: list[tuple[str, Any]] = [
        ("yara", lambda: _build_yara(report, sample)),
        ("sigma", lambda: _build_sigma(report)),
        ("suricata", lambda: _build_suricata(report)),
    ]
    for kind, build in builders:
        if kind == "sigma" and sigma_skip:
            continue
        if kind == "yara" and yara_skip:
            continue
        try:
            built = build()
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "detection_signatures: the %s draft raised (%s); skipping.",
                kind,
                exc,
            )
            continue
        # The Sigma builder drafts one rule per log source.
        for rule in built if isinstance(built, list) else [built]:
            if rule is not None:
                rule.printed, rule.standing = rule_standing(rule, report)
                rule.passed_check = analyst_print_gate(rule) is None
                rules.append(rule)
    logger.info(
        "detection_signatures: generated %d rule(s) (errors=%d, sigma_gated=%s, yara_gated=%s).",
        len(rules),
        sum(1 for r in rules if r.compile_error),
        "yes" if sigma_skip else "no",
        "yes" if yara_skip else "no",
    )
    return rules


def is_benign(report: MalwareReport) -> bool:
    """Whether the run's published verdict is Benign."""
    return str(getattr(report, "verdict", "") or "").strip().lower() == "benign"


# ---------------------------------------------------------------------------
# What the analyst report prints of a draft
# ---------------------------------------------------------------------------

# Why the analyst report does not print a draft's body, said beside its name;
# the evidence bundle prints every body.
NOT_PRINTED_UNCOMPILED = "it does not compile"
NOT_PRINTED_MISSES = "it does not match the sample it was drafted from"
NOT_PRINTED_HASH_ONLY = "it matches the sample by its {clauses} only, not by its content"
NOT_PRINTED_NOT_CHECKED = (
    "it was not run against the sample it was drafted from, so no match by its content is shown"
)
NOT_PRINTED_STORED_BEFORE = (
    "it was drafted before drafts were run against their sample, so no match by its content "
    "is shown"
)
# The one thing no draft was measured on, said on every Precision line.
_NOT_RETRO_HUNTED = (
    "not run against any other {what} (no retro-hunt), so how often it fires elsewhere is "
    "not measured"
)


def analyst_print_gate(rule: DetectionRule) -> str | None:
    """Why the analyst report does not print a draft's body, or ``None`` when it does.

    A rule an engine ran against the sample prints only where its strings
    clause held: a rule that matches the sample by a hash clause alone (its
    sha256, or the import hash a stored record may name) says nothing a hash
    lookup does not, and one whose content match is not shown carries no more.
    A behaviour or traffic rule, which no engine runs on a file, prints when it
    compiles. Every body, printed or not, is in the evidence bundle.
    """
    if rule.compile_error:
        return NOT_PRINTED_UNCOMPILED
    if rule.matches_sample is False:
        return NOT_PRINTED_MISSES
    if rule.matched_by is not None:
        if "strings" in rule.matched_by:
            return None
        clauses = " and ".join(part for part in rule.matched_by if part != "strings")
        return NOT_PRINTED_HASH_ONLY.format(clauses=clauses or "hash")
    if rule.sample_not_checked:
        return NOT_PRINTED_NOT_CHECKED
    if rule.kind == "yara":
        return NOT_PRINTED_STORED_BEFORE
    return None


def precision_line(rule: DetectionRule) -> str:
    """The Precision sentence of a draft the analyst report prints: what it was measured on.

    A file rule says how many of its strings its sample held; a behaviour or
    traffic rule says what it selects on. None was run on anything else, and
    each says so.
    """
    if rule.kind == "yara":
        strings = rule.sample_strings or []
        published = [item for item in strings if item.identifier.startswith("$s")]
        texts = [item for item in strings if item.identifier.startswith("$t")]
        stored = [item for item in strings if not item.identifier.startswith(("$s", "$t"))]
        counts = []
        if published or not (texts or stored):
            counts.append(
                f"{_found(published)} of {len(published)} published strings"
                + ("" if stored or texts else " found")
            )
        if texts:
            counts.append(
                f"{_found(texts)} of {len(texts)} texts of the program's own functions found"
            )
        if stored:
            counts.append(f"{_found(stored)} of {len(stored)} stored values found")
        return (
            "Precision: its strings match the sample it was drafted from ("
            + ", ".join(counts)
            + "), not its hash alone; "
            + _NOT_RETRO_HUNTED.format(what="file")
            + "."
        )
    if rule.kind == "sigma":
        return (
            "Precision: it selects on values this run publishes or a sandbox recorded"
            + (f" ({rule.no_event_read}); " if rule.no_event_read else "; ")
            + _NOT_RETRO_HUNTED.format(what="log")
            + "."
        )
    return (
        "Precision: it matches only the network indicators this run publishes"
        + (f" ({rule.no_event_read}); " if rule.no_event_read else "; ")
        + _NOT_RETRO_HUNTED.format(what="traffic")
        + "."
    )


def rule_standing(rule: DetectionRule, report: MalwareReport | None = None) -> tuple[bool, str]:
    """Whether the analyst report prints a draft's body, and the sentence it says beside it.

    The one source of that sentence: the analyst report prints it, and the
    record carries it (``DetectionRule.printed`` and ``standing``) for every
    other reader, the console's rule card among them. A draft that passed the
    check is printed where ``report``'s shape does not leave the bodies to the
    evidence bundle (``report_shape``); its sentence is the same either way.
    """
    why = analyst_print_gate(rule)
    if why is None:
        left = report is not None and RULE_BODIES in shape_of(report).left
        return not left, precision_line(rule)
    return False, f"Not printed in the analyst report: {why}; its body is in the evidence bundle."


def _found(strings: list[SampleString]) -> int:
    return sum(1 for item in strings if item.offset is not None)


# ---------------------------------------------------------------------------
# Hunting query
# ---------------------------------------------------------------------------

# How many values of one field the query lists, the longest value it quotes,
# and the fewest characters a URL path holds besides its slashes to be queried
# on (``/`` or ``/a/`` stands in any site's traffic).
_HUNT_VALUES = 20
_HUNT_VALUE_CHARS = 200
_HUNT_LEAST_PATH = 3
# The characters a quoted value never carries: format characters (a bidi
# override, a zero-width joiner) and line and paragraph separators.
_HUNT_DROPPED = frozenset({"Cf", "Zl", "Zp"})


def hunting_query(report: MalwareReport) -> list[str] | None:
    """A query for the requests the sample's code sends, to any host but the published ones.

    Built from the IOC table's published rows, the ones the drafts read
    (:func:`_published_rows`): the user agents the code sends
    and the paths of its URLs, each worth querying on its own, joined by
    ``and``, and the published hosts left out, so a match is a candidate for
    more of the same infrastructure. ``None`` when the run publishes no user
    agent and no URL path to query on, and on a run that drafted no rule (the
    drafting switched off, or a Benign verdict): the query is drafted with the
    rules. Field names are neutral, for the reader to map to a log's own.
    """
    from urllib.parse import urlsplit

    if not getattr(report, "detection_signatures", None):
        return None
    rows = _matchable_rows(report)
    agents: list[str] = []
    paths: list[str] = []
    hosts: list[str] = []
    for row in rows:
        kind = str(getattr(row, "kind", "") or "")
        value = str(getattr(row, "value", "") or "").strip()
        if not value:
            continue
        if kind == _USER_AGENT_KIND:
            _once_in(agents, value)
        elif kind == "url":
            try:
                parts = urlsplit(value)
            except ValueError:
                continue
            if len(parts.path.strip("/")) >= _HUNT_LEAST_PATH:
                _once_in(paths, parts.path)
            if parts.hostname:
                _once_in(hosts, parts.hostname.lower())
        elif kind in ("domain", "ip"):
            _once_in(hosts, value.lower())
    if not agents and not paths:
        return None
    lines: list[str] = []
    for field_name, values in (("user_agent", agents), ("url_path", paths)):
        if values:
            lines.append(("and " if lines else "") + _hunt_condition(field_name, values))
    if hosts:
        lines.append("and not " + _hunt_condition("host", hosts))
    return lines


def _once_in(values: list[str], value: str) -> None:
    if value not in values:
        values.append(value)


def _hunt_condition(field_name: str, values: list[str]) -> str:
    """``field = "v"`` or ``field in ("a", "b")``, every value quoted; a cut list says so."""
    shown = [_hunt_quoted(value) for value in values[:_HUNT_VALUES]]
    rest = len(values) - len(shown)
    tail = f"  // {rest} more in the IOC table" if rest > 0 else ""
    if len(shown) == 1:
        return f"{field_name} = {shown[0]}{tail}"
    return f"{field_name} in ({', '.join(shown)}){tail}"


def _hunt_quoted(value: str) -> str:
    """A value in double quotes on one line: control, format and separator characters dropped."""
    cleaned = "".join(
        c for c in value if c >= " " and unicodedata.category(c) not in _HUNT_DROPPED
    )[:_HUNT_VALUE_CHARS]
    return '"' + cleaned.replace("\\", "\\\\").replace('"', '\\"') + '"'


# The IOC-table kinds a draft may match on, and the network kinds among them.
_DRAFT_STRING_KINDS = frozenset(
    {"url", "domain", "ip", "registry", "registry_value", "mutex", "command", "path"}
)
_DRAFT_NETWORK_KINDS = frozenset({"domain", "ip", "url"})
# The IOC-table kind of a user agent the code sends, which a Suricata draft
# matches in the request header and no other draft reads.
_USER_AGENT_KIND = "user_agent"


def _table_rows(report: MalwareReport) -> list[Any]:
    """Every row of the report's IOC table, built where the report holds none yet."""
    rows = list(getattr(report, "consolidated_iocs", None) or [])
    if not rows:
        from malspark.reporting.builder import build_consolidated_iocs

        rows = build_consolidated_iocs(report)
    return rows


def _published_rows(report: MalwareReport) -> list[Any]:
    """The rows of the report's IOC table this run publishes, in the table's order.

    The table the report prints and ``/iocs`` serves, and the one publish rule's
    answer on each row: a draft matches only on what the platform publishes.
    """
    from malspark.reporting.renderers.stix_renderer import publishes

    return [row for row in _table_rows(report) if publishes(getattr(row, "published", ""))]


def _matchable_rows(report: MalwareReport) -> list[Any]:
    """The published rows a draft may match on: every one but a row listed only.

    A generic name the analysis states is published with a note that it may
    match ordinary software (``stated_host_values.listed_only``): it is never a
    YARA string, a Sigma selection, a Suricata content or a hunting value.
    """
    from malspark.reporting.stated_host_values import listed_only

    return [row for row in _published_rows(report) if not listed_only(row.published)]


def _as_exported(row: Any) -> str:
    """A row's value as every export writes it: a registry path under its hive's full name.

    The guest user's own hive is that user's ``HKEY_CURRENT_USER``
    (``dedupe.full_hive``): its identifier is on no other machine.
    """
    value = str(getattr(row, "value", "") or "")
    return full_hive(value) if getattr(row, "kind", "") in REGISTRY_KINDS else value


def _why_published(row: Any) -> str:
    """``<value>: published because <reason>``, one line a draft's comment carries.

    The comment is reading text beside the rule, not the rule: the value and
    every network value in the reason are defanged by the report's own
    defanger, as on every other surface. The rule's strings and contents stay
    as they compile. A value only a further detonation observed says so after
    the reason (:func:`_later_only`).
    """
    from malspark.reporting.defang import defang
    from malspark.reporting.renderers.markdown import _defanged_text

    answer = str(getattr(row, "published", "") or "")
    why = answer.split(":", 1)[1].strip() if ":" in answer else "the publish rule published it"
    value = _as_exported(row)
    kind = str(getattr(row, "kind", "") or "")
    shown = defang(value, kind) if kind in _DRAFT_NETWORK_KINDS else value
    said = f"{_defanged_text(shown)}: published because {_defanged_text(why)}"
    later = _later_only(row)
    if later:
        said += f"; {later}"
    # A comment is one line: no control character reaches it.
    return "".join(c if c >= " " else " " for c in said)


def _later_only(row: Any) -> str:
    """The words a draft writes beside a value only a further detonation observed; ``""`` else.

    The row's own mark (``ConsolidatedIOC.observed_in``) as every surface
    words it (``detonation_marks.later_only_words``), the launch text inert on
    one line. A value the job's own detonation observed too carries none.
    """
    from malspark.reporting.detonation_marks import later_only_words

    return later_only_words(getattr(row, "observed_in", None) or ())


# Names that assert an attribution the report does not actually have. A rule
# titled after any of these is the ``Malspark_AutoGen_unknown`` stub this
# guardrail exists to stop.
_PLACEHOLDER_NAMES: frozenset[str] = frozenset({"unknown", "unclassified", "none", "n/a", ""})


def _rule_name_seed(report: MalwareReport) -> str:
    """Return the value rule naming is derived from.

    Single source of truth for the YARA and Sigma naming fallbacks so the gate
    can reason about the name that will actually be emitted.
    """
    from malspark.reporting.export_gate import family_names_nothing, names_the_withheld_family
    from malspark.reporting.models import stated_family
    from malspark.reporting.renderers.stix_renderer import category_type_words

    attribution = getattr(report, "attribution", None)
    family = getattr(attribution, "family", None) if attribution is not None else None
    category = getattr(report, "malware_category", None)
    if family_names_nothing(report):
        if stated_family(family):
            # The category may hold the family's name or an alias only the judge's bundle
            # gives: the words it has for a type of malware are kept, and no other.
            withheld = names_the_withheld_family(report)
            types = (word for word, _kind in category_type_words(category) if not withheld(word))
            category = " ".join(dict.fromkeys(types))
        family = None
    return str(family or category or "unknown")


def _rule_name_component(report: MalwareReport) -> str:
    """The family/category component of a generated rule name.

    Falls back to the sample hash when nothing is attributed. The D11
    placeholder check gates YARA and Sigma, but Suricata is
    deliberately ungated — its rule body fires on network IOCs, which stay valid
    whether or not the family is known, so refusing it would throw away a good
    signature. The *name* still has to be honest, and it was not: an
    unattributed report produced ``Malspark_AutoGen_Suricata_unknown``, asserting
    an attribution the report does not have. Naming it after the sample says
    exactly what the rule matches and claims nothing else.
    """
    seed = _rule_name_seed(report)
    if seed.strip().lower() in _PLACEHOLDER_NAMES:
        sha256 = (report.identity.hashes.sha256 or "").strip()
        return _safe_rule_name(f"Sample_{sha256[:12]}") if sha256 else "Sample"
    return _safe_rule_name(seed)


def _family_grounded_reason(report: MalwareReport) -> str | None:
    """Shared family-grounding gate (D11 guardrail).

    Returns a human-readable refusal reason when the attribution carries
    a family name without grounding. Used by both the Sigma and YARA
    gates so the two stay in lockstep — the 2026-05-29 Linux ELF audit
    found YARA was unconditionally emitting ``Malspark_AutoGen_unknown``
    even when family_grounded=false because the YARA gate was missing.
    """
    from malspark.reporting.export_gate import family_names_nothing

    attribution = getattr(report, "attribution", None)
    if attribution is None:
        return None
    family = getattr(attribution, "family", None)
    if family and family_names_nothing(report):
        return f"ungrounded family '{family}' (D11 guardrail)"

    # The guardrail was still being defeated from the other
    # side. With NO family attributed, ``family_grounded`` is vacuously True, so
    # the check above passes — but rule naming falls back to
    # ``family or malware_category or sha256[:12]``, and when the category is
    # also unresolved that yields the literal ``Malspark_AutoGen_unknown`` stub the
    # 2026-05-29 Linux ELF audit created this gate to stop. A rule named after a
    # placeholder asserts an attribution the report does not have, so refuse it
    # regardless of which field produced the placeholder.
    if _rule_name_seed(report).strip().lower() in _PLACEHOLDER_NAMES:
        return "no resolved family or category — rule name would be a placeholder"
    return None


def _sigma_gate_reason(report: MalwareReport) -> str | None:
    """Sigma gate — block when the rule would embed an unverified
    family name in its title (the ungrounded-family FP).

    Originally also blocked on ``platform == "unknown"``, but that broke
    legitimate test scenarios where the sample bytes aren't reachable
    and platform inference falls through. The family-ungrounded case is
    the discriminating signal: it's the only path that produces a Sigma
    rule named after an LLM hallucination.
    """
    return _family_grounded_reason(report)


def _yara_gate_reason(report: MalwareReport) -> str | None:
    """YARA gate — mirror the Sigma gate.

    A Linux ELF audit's report f072cd22 shipped a stub
    ``Malspark_AutoGen_unknown`` YARA rule even though family_grounded=false
    because the previous gate was Sigma-only. The rule body's
    ``description = "Auto-generated, verdict=Malware, family=unknown"``
    misleads downstream consumers — refuse generation outright instead.
    """
    return _family_grounded_reason(report)


# ---------------------------------------------------------------------------
# YARA
# ---------------------------------------------------------------------------


def _only_extracted(row: Any) -> bool:
    """Whether a row stands in the table as an address the sandbox extracted by itself.

    It was read out of the sample's memory or a file it wrote, so nothing says
    that a file of the family holds it as it is.
    """
    return bool(getattr(row, "source", None) == EXTRACTED_SOURCE)


def _strings_asked(rows: Sequence[Any]) -> int:
    """How many of ``rows`` a file must hold: as many as without what the sandbox extracted,
    and never one of several."""
    others = sum(not _only_extracted(row) for row in rows)
    return max(_strings_needed(others or len(rows)), min(len(rows), 2))


def _yara_rows(report: MalwareReport) -> tuple[list[Any], list[tuple[str, str]]]:
    """The published rows a YARA draft may declare as strings, and each file name left out, why."""
    rows = [row for row in _matchable_rows(report) if _yara_string_eligible(row)]
    # What the sandbox extracted takes the room the other strings leave.
    rows.sort(key=_only_extracted)
    if not any(row.kind == "path" for row in rows):
        return rows, []
    record = file_record(report)
    allowed: list[Any] = []
    left_out: list[tuple[str, str]] = []
    for row in rows:
        why = never_matched_on(report, record, row.value) if row.kind == "path" else ""
        if why:
            left_out.append((row.value, why))
        else:
            allowed.append(row)
    return allowed, left_out


def _build_yara(report: MalwareReport, sample: OwnSample | None = None) -> DetectionRule | None:
    """The YARA draft, made a second time from what the scan of the first found in the file.

    A file's name the platform's launcher gave, or that carries one of several
    different endings, is no string (``file_acts.never_matched_on``), and
    neither is a published value the check finds nowhere in the file, or one
    that stands inside another string of the draft: a string no file of the
    family is known to hold, and one counted twice, only make ``N of them``
    say less. The first scan asks for the drafted rows, for every further one
    that may take such a place, and for the texts of the program's own
    functions (``own_texts``), so one more draft and one more scan are enough
    for any number of them. The texts are a group of their own, longest first,
    each in the encoding the file holds it in, and only where enough are
    found. Both scans share the check's budget; where the second does not fit,
    what the first found stands, and the draft says so. Each value left out is
    counted in the draft's closing comments. Where the file could not be
    scanned nothing says that it lacks a value: every one stays, and no text
    is added.

    An address only the sandbox's extraction states that stays adds a string
    and never to the count a file must hold (:func:`_strings_asked`).
    """
    if not report.identity.hashes.sha256:
        return None
    rows, files_left_out = _yara_rows(report)
    counts = Counter(why for _value, why in files_left_out)
    run_only = seen_only_in_a_detonation(report)
    room = _MAX_YARA_STRINGS
    texts, texts_left_out = usable_texts(report) if sample is not None else ([], Counter())
    began = time.monotonic()
    rule, found = _draft_yara(
        report,
        sample,
        rows[:room],
        len(rows),
        counts,
        rows[room:],
        texts_asked=[_DraftedText(text) for text in texts],
    )
    kept, gone = _rows_held(rows, found.rows, room)
    held = [text for text in found.texts if text.offset is not None][:_MAX_OWN_TEXTS]
    if len(held) < _LEAST_OWN_TEXTS:
        held = []
    if sample is not None and (gone or held):
        said: Counter[str] = Counter()
        extracted = 0
        for n, why in gone:
            row = rows[n]
            if why == _NOT_HELD and _only_extracted(row):
                extracted += 1
                why = _EXTRACTED_NOT_HELD
            elif why == _NOT_HELD and row.kind == "path" and run_only(row):
                why = NOT_IN_THE_FILE
                counts[why] += 1
            else:
                said[why] += 1
            files_left_out.append((row.value, why))
        # ``on_open`` is said once: both scans open one file.
        rest = replace(sample, spent_seconds=time.monotonic() - began, on_open=None)
        first = rule
        rule, _found = _draft_yara(
            report,
            rest,
            [rows[n] for n in kept],
            len(rows) - len(gone),
            counts,
            extracted_left_out=extracted,
            values_left_out=said,
            texts=held,
            texts_left_out=texts_left_out if held else Counter(),
        )
        if rule.sample_not_checked:
            asked_for = _strings_asked([rows[n] for n in kept])
            rule = _with_first_answer(rule, first, [found.rows[n] for n in kept], asked_for, held)
    if rule.sample_not_checked:
        logger.info(
            "detection_signatures: the YARA draft was not checked against its sample: %s.",
            rule.sample_not_checked,
        )
    rule.values_left_out = [ValueLeftOut(value=value, why=why) for value, why in files_left_out]
    return rule


def _rows_held(
    rows: Sequence[Any], found: Sequence[int | None], room: int
) -> tuple[list[int], list[tuple[int, str]]]:
    """The places of the first ``room`` rows the file holds, each counted once, and each row
    left out before the last of them, with why.

    ``found`` is where the scan found each row; empty, it says nothing and every row stays.
    Of two that stand one inside the other the longer stays, but never an address the
    sandbox only extracted for a published value. A row past a full draft is left out for
    its room alone.
    """
    if not found:
        return list(range(min(room, len(rows)))), []
    folded = [_as_exported(row).lower() for row in rows]
    extracted = [_only_extracted(row) for row in rows]
    kept: list[int] = []
    why: dict[int, str] = {}
    for n in range(len(rows)):
        if found[n] is None:
            why[n] = _NOT_HELD
        elif any(folded[n] in folded[k] for k in kept):
            why[n] = _INSIDE_ANOTHER
        elif extracted[n] and any(folded[k] in folded[n] and not extracted[k] for k in kept):
            why[n] = _HOLDS_ANOTHER
        else:
            inside = [k for k in kept if folded[k] in folded[n]]
            why.update(dict.fromkeys(inside, _INSIDE_ANOTHER))
            kept = [*(k for k in kept if k not in inside), n]
            if len(kept) == room:
                break
    return kept, sorted(why.items())


def _with_first_answer(
    rule: DetectionRule,
    first: DetectionRule,
    found: list[int | None],
    needed: int,
    texts: Sequence[_DraftedText] = (),
) -> DetectionRule:
    """``rule``, whose own scan gave no answer, with what the scan of the ``first`` draft found.

    ``found`` is where that scan found each published string of ``rule``, of
    which its strings clause asks for ``needed``, and ``texts`` the texts of the
    program's own functions it holds, each found by that scan; the
    stored values are the same in both. A clause that held holds still, since
    only strings the file lacks went, and the strings clause holds too where
    the strings that took their places bring it to its count.
    """
    held = first.matched_by or []
    enough = bool(texts) or (bool(found) and sum(offset is not None for offset in found) >= needed)
    matched_by: list[RuleClause] = [part for part in held if part != "strings"]
    if enough or "strings" in held:
        matched_by.append("strings")
    said = FIRST_SCAN_STANDS.format(why=rule.sample_not_checked)
    # A comment is one line, whatever the engine's refusal says.
    comment = "".join(c if c >= " " else " " for c in said)
    return rule.model_copy(
        update={
            "body": f"{rule.body}\n// {comment}",
            "matches_sample": bool(matched_by),
            "matched_by": matched_by,
            "sample_strings": [
                *(SampleString(identifier=f"$s{n}", offset=at) for n, at in enumerate(found)),
                *(
                    SampleString(identifier=f"$t{n}", offset=text.offset)
                    for n, text in enumerate(texts)
                ),
                *(s for s in first.sample_strings or [] if not s.identifier.startswith("$s")),
            ],
            "sample_not_checked": None,
        }
    )


class _Found(NamedTuple):
    """Where a draft's scan found the rows it declares and asks for, and the texts it asks for;
    both empty where the file was not scanned."""

    rows: list[int | None]
    texts: list[_DraftedText]


def _draft_yara(
    report: MalwareReport,
    sample: OwnSample | None,
    rows: list[Any],
    eligible: int,
    files_left_out: Counter[str],
    asked: Sequence[Any] = (),
    extracted_left_out: int = 0,
    values_left_out: Counter[str] | None = None,
    texts: Sequence[_DraftedText] = (),
    texts_asked: Sequence[_DraftedText] = (),
    texts_left_out: Counter[str] | None = None,
) -> tuple[DetectionRule, _Found]:
    """One YARA rule that matches the sample by hash and IOC strings, and where its rows were found.

    ``rows`` are the published rows it declares, of ``eligible`` in all,
    ``files_left_out`` how many file names were left out, by why,
    ``extracted_left_out`` how many addresses the sandbox extracted,
    ``values_left_out`` how many other rows, by why, and
    ``asked`` rows it does not declare that its check looks for besides.
    ``texts`` are the texts of the program's own functions it declares,
    ``texts_left_out`` how many it does not for what they hold, by why, and
    ``texts_asked`` the ones the check looks for besides. The second answer is
    the first offset of each of ``rows`` and ``asked``, ``None`` for one found
    nowhere, and the same of ``texts_asked``; empty where the file was not scanned.

    Conditions chained with ``or`` so any one fingerprint triggers the rule:
    - ``hash.sha256(0, filesize) == "..."`` always present (sha256 is required)
    - the strings clause (``N of them``) when the draft declares strings

    The import hash is no clause: it also matches files that are not the
    sample, every one whose import table is the same set, so a rule named for
    a family is never satisfied by it. Its value is kept in the rule's
    ``meta:`` (``imphash``), on the line after the sha256.

    The strings are the published rows of the IOC table (``$sN``) and the
    values the sample stores that a tool read as a decoder's seed (``$dN``) or
    a name hash (``$hN``, ``report.code_constants``, chosen by
    :func:`stored_selection`), and the texts only the program's own functions
    refer to (``$tN``, ``own_texts``), each group with a quantifier of its own,
    and nothing else. The import names the pack's
    technique rules fired on used to be strings here too, and ``8 of them``
    over common API names matches a great deal of ordinary software: an import
    name is not an indicator this run publishes. A published value the sample
    keeps encoded is in no byte of the file, and a draft of such values alone
    matched its sample by its hash only.

    The rule that compiles is checked against ``sample``, the file it was
    drafted from, through the probe ruleset rendered beside it
    (:func:`_render_yara`), and the record carries what that found or why the
    rule was not checked.
    """
    sha256 = report.identity.hashes.sha256
    imphash = report.identity.hashes.imphash
    strings: list[tuple[str, str]] = []  # (slot, value)
    registry: set[str] = set()  # the slots whose value is a registry path
    reasons: dict[str, str] = {}  # slot -> why the value is published
    sources: list[str] = [f"sha256:{sha256}"]

    for row in rows:
        slot = f"$s{len(strings)}"
        strings.append((slot, _as_exported(row)))
        if row.kind in REGISTRY_KINDS:
            registry.add(slot)
        reasons[slot] = _why_published(row)
        sources.append(f"string:{row.kind}:{_as_exported(row)}")
    beside = [
        (_yara_registry_string if row.kind in REGISTRY_KINDS else _yara_string)(_as_exported(row))
        for row in asked
    ]
    beside.extend(text.declared for text in texts_asked)
    declared_texts: list[tuple[str, str]] = []
    entry = report.own_texts.entry if texts and report.own_texts is not None else ""
    for text in texts:
        slot = f"$t{len(declared_texts)}"
        declared_texts.append((slot, text.declared))
        reasons[slot] = f"a text of the program's own function {text.own.function}; {entry}"
        sources.append(f"own_text:{text.own.function}:{entry}")

    # The values the sample stores as they are, which a draft matches the
    # file's own bytes on where the published values are kept encoded.
    chosen = stored_selection(report)
    seeds: list[tuple[str, bytes]] = []
    hashes: list[tuple[str, bytes]] = []
    for item, raw in chosen.used:
        group, prefix = (seeds, "$d") if item.role == "seed" else (hashes, "$h")
        slot = f"{prefix}{len(group)}"
        group.append((slot, raw))
        reasons[slot] = _why_stored(item)
        sources.append(f"constant:{item.value}:{item.entry}")

    # Gated above when the seed is a placeholder, so this normally uses the real
    # family; _rule_name_component keeps the name honest anyway should the gate
    # ever be relaxed.
    # The start of the digest keeps the rules of two samples of one family apart: a
    # ruleset that holds both would not load with one name twice.
    rule_name = f"Malspark_AutoGen_{_rule_name_component(report)}"
    if sha256 and not rule_name.endswith(sha256[:8]):
        rule_name = f"{rule_name}_{sha256[:8]}"

    rendered = _render_yara(
        rule_name=rule_name,
        sha256=sha256,
        imphash=imphash,
        strings=strings,
        family=report.attribution.family or report.malware_category or "unknown",
        verdict=report.verdict_as_published(),
        generated_at_iso=report.generated_at.isoformat(),
        reasons=reasons,
        seeds=seeds,
        hashes=hashes,
        registry=registry,
        asked=beside,
        needed=_strings_asked(rows),
        texts=declared_texts,
    )
    body = rendered.draft

    if eligible > len(rows):
        body += "\n// " + LEFT_OUT_COMMENT.format(rest=eligible - len(rows), what="strings")
    if chosen.left_out:
        body += "\n// " + chosen.comment()
    if files_left_out:
        body += "\n// " + FILES_LEFT_OUT.format(counted=counted_reasons(files_left_out))
    if extracted_left_out:
        body += "\n// " + EXTRACTED_LEFT_OUT.format(n=extracted_left_out)
    if values_left_out:
        body += "\n// " + VALUES_LEFT_OUT.format(counted=counted_reasons(values_left_out))
    if texts_left_out:
        body += "\n// " + OWN_TEXTS_LEFT_OUT.format(counted=counted_reasons(texts_left_out))
    compiled, compile_error = _compile_yara(body)
    if compiled is None:
        check = _SampleCheck(
            not_checked=NOT_CHECKED_UNCOMPILED if _YARA_AVAILABLE else NOT_CHECKED_NO_ENGINE
        )
    else:
        slots = [slot for slot, _value in [*strings, *declared_texts]]
        slots += [slot for slot, _raw in [*seeds, *hashes]]
        check = _run_on_sample(rendered, slots, sample)
    rule = DetectionRule(
        kind="yara",
        name=rule_name,
        body=body,
        source_evidence=sources,
        compile_error=compile_error,
        matches_sample=check.matches,
        matched_by=check.matched_by,
        sample_strings=check.strings,
        sample_not_checked=check.not_checked,
    )
    looked_for = [*(item.offset for item in (check.strings or [])[: len(rows)])]
    return rule, _Found(
        [*looked_for, *check.asked[: len(asked)]],
        [
            replace(text, offset=at, wide=_in_both_encodings(text.own.matched)[1][:4] == opened)
            for text, at, opened in zip(
                texts_asked, check.asked[len(asked) :], check.opens[len(asked) :], strict=False
            )
        ],
    )


def _render_yara(
    *,
    rule_name: str,
    sha256: str,
    imphash: str | None,
    strings: list[tuple[str, str]],
    family: str,
    verdict: str,
    generated_at_iso: str,
    reasons: dict[str, str] | None = None,
    seeds: list[tuple[str, bytes]] | None = None,
    hashes: list[tuple[str, bytes]] | None = None,
    registry: Collection[str] = (),
    asked: Sequence[str] = (),
    needed: int | None = None,
    texts: Sequence[tuple[str, str]] = (),
) -> _YaraSources:
    """The drafted rule and its probe ruleset, written from the same declarations.

    Each string is declared once, text and modifiers, and each clause of the
    condition once; the draft and the probe are both written from those, so
    the rule the report publishes and the rules its check scans cannot drift
    apart. The probe's strings clause is the draft's quantifier over the probe
    string rules where the draft has it over ``them``.

    ``seeds`` (``$dN``) and ``hashes`` (``$hN``) are the values the sample
    stores, each declared as its bytes. Together they are one group of the
    strings clause, beside the published strings' group (``$sN``): every seed
    and a quantifier of the hashes, ``all of ($d*) and k of ($h*)``. The group
    is written only with a seed and a hash both; a draft with no such group is
    written as it always was.

    ``registry`` names the slots whose value is a registry path, declared under
    every name its hive has (:func:`_yara_registry_string`). ``asked`` are
    strings the probe alone declares, each as a draft would. ``texts`` (``$tN``)
    are the texts of the program's own functions, each as it is declared, a
    group with a count of its own (:func:`_strings_needed`).
    ``needed`` is how many of ``strings`` a file must hold where that is not
    the share of all of them (:func:`_strings_needed`).

    ``imphash`` is written in ``meta:`` only, never as a clause, so the rule
    imports no module but ``hash``.
    """
    imports = ['import "hash"']
    seeds, hashes = list(seeds or []), list(hashes or [])
    stored = [*seeds, *hashes] if seeds and hashes else []

    def _declared(slot: str, value: str) -> str:
        return (_yara_registry_string if slot in registry else _yara_string)(value)

    declared = [(slot, _declared(slot, value)) for slot, value in strings]
    declared += texts
    declared += [(slot, f"{{ {raw.hex(' ')} }}") for slot, raw in stored]
    needed = _strings_needed(len(strings)) if needed is None else needed
    quantifier = str(needed) if needed >= 2 else "any"
    clauses: list[tuple[RuleClause, str]] = [
        ("sha256", f'hash.sha256(0, filesize) == "{_escape_yara(sha256)}"')
    ]
    # Each group of the strings clause: its quantifier, its slots in the draft
    # and the probe's string rules standing for them, in the declared order.
    string_rules = tuple(f"{_PROBE_STRING}{index}" for index in range(len(declared)))
    # Each group as the draft writes it and as the probe writes it over the
    # probe's string rules standing for the same strings.
    drafted: list[str] = []
    probed: list[str] = []
    if strings:
        drafted.append(f"({quantifier} of ($s*))")
        probed.append(f"({quantifier} of ({', '.join(string_rules[: len(strings)])}))")
    if texts:
        on_texts = string_rules[len(strings) : len(strings) + len(texts)]
        drafted.append(f"({_strings_needed(len(texts))} of ($t*))")
        probed.append(f"({_strings_needed(len(texts))} of ({', '.join(on_texts)}))")
    if stored:
        need = _hashes_quantifier(len(hashes))
        first = len(strings) + len(texts)
        on_seeds = string_rules[first : first + len(seeds)]
        on_hashes = string_rules[first + len(seeds) :]
        drafted.append(f"(all of ($d*) and {need} of ($h*))")
        probed.append(f"(all of ({', '.join(on_seeds)}) and {need} of ({', '.join(on_hashes)}))")
    if strings and not stored and not texts:
        clauses.append(("strings", f"{quantifier} of them"))
    elif stored or texts:
        clauses.append(("strings", " or ".join(drafted)))

    lines: list[str] = [*imports, ""]
    lines.append(f"rule {rule_name}")
    lines.append("{")
    lines.append("    meta:")
    lines.append('        author = "Malspark Auto-Generator"')
    verdict_safe = _escape_yara(verdict)
    family_safe = _escape_yara(family)
    lines.append(
        f'        description = "Auto-generated, verdict={verdict_safe}, family={family_safe}"'
    )
    lines.append(f'        sha256 = "{_escape_yara(sha256)}"')
    if imphash:
        lines.append(f'        imphash = "{_escape_yara(imphash)}"')
    lines.append(f'        generated_at = "{_escape_yara(generated_at_iso)}"')
    if declared:
        lines.append("    strings:")
        for slot, text in declared:
            why = (reasons or {}).get(slot)
            lines.append(f"        {slot} = {text}" + (f"  // {why}" if why else ""))
    lines.append("    condition:")
    lines.append("        " + " or ".join(f"({condition})" for _part, condition in clauses))
    lines.append("}")

    asked_rules = tuple(f"{_PROBE_ASKED}{index}" for index in range(len(asked)))
    alone = [
        *zip(string_rules, (text for _slot, text in declared), strict=True),
        *zip(asked_rules, asked, strict=True),
    ]
    probe: list[str] = [*imports, ""]
    probe.extend(f"rule {name} {{ strings: $a = {text} condition: $a }}" for name, text in alone)
    over_probes = f"{quantifier} of ({', '.join(string_rules)})"
    if stored or texts:
        over_probes = " or ".join(probed)
    for part, condition in clauses:
        written = over_probes if part == "strings" else condition
        probe.append(f"rule {_PROBE_PART}{part} {{ condition: {written} }}")
    whole = " or ".join(f"({_PROBE_PART}{part})" for part, _condition in clauses)
    probe.append(f"rule {_PROBE_WHOLE} {{ condition: {whole} }}")
    return _YaraSources(
        draft="\n".join(lines) + "\n",
        probe="\n".join(probe) + "\n",
        string_rules=string_rules,
        parts=tuple(part for part, _condition in clauses),
        asked_rules=asked_rules,
    )


def _strings_needed(count: int) -> int:
    """How many of a draft's published strings must stand in a file: a third of them, two at
    least; the one of a draft with one."""
    return max(2, count // 3) if count >= 2 else 1


def _hashes_quantifier(count: int) -> str:
    """How many of a draft's function-name hashes must stand in a file: all of a few, else half."""
    return "all" if count <= 3 else str(max(3, count // 2))


@dataclass(frozen=True)
class StoredSelection:
    """Which of the values the sample stores a draft matches on, and how many it leaves out.

    ``used`` holds each drafted value with its four bytes, seeds first; ``read``
    is how many the report holds; ``why`` says why none is drafted, when none is.
    """

    used: tuple[tuple[Any, bytes], ...]
    read: int
    why: str = ""

    @property
    def left_out(self) -> int:
        return self.read - len(self.used)

    def comment(self) -> str:
        """The draft's closing comment on the values it leaves out."""
        rest = self.left_out
        return STORED_LEFT_OUT_COMMENT.format(
            rest=rest,
            s="s" if rest != 1 else "",
            are="are" if rest != 1 else "is",
            why=f" ({self.why})" if self.why else "",
        )


def stored_selection(report: MalwareReport) -> StoredSelection:
    """The stored values (``report.code_constants``) one YARA draft of ``report`` matches on.

    Every seed and function-name hash its answer's own figures hold
    (``code_constants.held``), each up to its cap, when a held seed and at
    least two held hashes stand; none otherwise. With no seed read, or fewer
    than two hashes, none, and why as before; a value a test held out is
    counted with that test, a hash read back from a stored report with that
    reason (its answer's figures are not kept), and a held value the group
    then leaves out with the group's reason.
    """
    from malspark.reporting.code_constants import (
        CHANCE_BOUND,
        LEAST_RESULTS_PER_SEED,
        held,
        little_endian,
        read_back,
    )

    seeds: list[tuple[Any, bytes]] = []
    hashes: list[tuple[Any, bytes]] = []
    read = 0
    for item in getattr(report, "code_constants", None) or []:
        raw = little_endian(item.value)
        if raw is None:
            continue
        read += 1
        (seeds if item.role == "seed" else hashes).append((item, raw))
    if not seeds:
        return StoredSelection((), read, NO_STORED_GROUP_NO_SEED if read else "")
    if len(hashes) < _LEAST_HASHES:
        return StoredSelection((), read, NO_STORED_GROUP_FEW_HASHES)
    held_seeds = [pair for pair in seeds if held(pair[0])]
    held_hashes = [pair for pair in hashes if held(pair[0])]
    why: list[str] = []
    if len(held_seeds) < len(seeds):
        n = len(seeds) - len(held_seeds)
        its = "its" if n == 1 else "their"
        why.append(STORED_SEEDS_NOT_HELD.format(n=n, least=LEAST_RESULTS_PER_SEED, its=its))
    stored = sum(1 for item, _raw in hashes if read_back(item))
    if len(held_hashes) + stored < len(hashes):
        n = len(hashes) - len(held_hashes) - stored
        what, its = ("a name hash", "its") if n == 1 else ("name hashes", "their")
        why.append(
            STORED_HASHES_NOT_HELD.format(n=n, what=what, bound=f"{CHANCE_BOUND:g}", its=its)
        )
    if stored:
        what, its = ("a name hash", "its") if stored == 1 else ("name hashes", "their")
        why.append(STORED_HASHES_READ_BACK.format(n=stored, what=what, its=its))
    if not held_seeds or len(held_hashes) < _LEAST_HASHES:
        if held_seeds or held_hashes:
            why.append(
                NO_STORED_GROUP_NO_HELD_SEED if not held_seeds else NO_STORED_GROUP_FEW_HASHES
            )
        return StoredSelection((), read, "; ".join(why))
    used = (*held_seeds[:_MAX_YARA_SEEDS], *held_hashes[:_MAX_YARA_HASHES])
    past = len(held_seeds) + len(held_hashes) - len(used)
    if why and past:
        why.append(STORED_PAST_ROOM.format(n=past))
    return StoredSelection(used, read, "; ".join(why))


def stored_left_out(rule: Any) -> tuple[int, str]:
    """How many stored values a YARA draft's closing comment says it leaves out, and why.

    Read from the draft itself, so a report says what its stored draft did,
    whichever tests the draft was built under; ``(0, "")`` for a draft whose
    body carries no such comment.
    """
    found = _STORED_LEFT_OUT_LINE.search(str(getattr(rule, "body", "") or ""))
    if found is None:
        return 0, ""
    return int(found.group("rest")), found.group("why") or ""


def _why_stored(item: Any) -> str:
    """``<value>: <meaning>; <where>; <entry>``, one line a draft's comment carries."""
    where = f"; first at file offset {item.first_offset}" if item.first_offset else ""
    entry = f"; {item.entry}" if item.entry else ""
    said = f"{item.value}: {item.meaning}{where}{entry}"
    return "".join(
        c if c >= " " else " " for c in said if unicodedata.category(c) not in _HUNT_DROPPED
    )


def _yara_string_eligible(ioc: Any) -> bool:
    """Filter out IOCs that would produce noisy or unsafe YARA strings."""
    value = str(getattr(ioc, "value", "") or "")
    if not value:
        return False
    if len(value) < 4 or len(value) > 200:
        return False
    kind = str(getattr(ioc, "kind", "") or "")
    # A value's name alone is one many programs hold; with its key it is a place of its own.
    if kind == "registry_value" and "\\" not in value:
        return False
    return kind in _DRAFT_STRING_KINDS


def _yara_string(value: str) -> str:
    """A published value as a rule's string: its text, or its bytes where text cannot say it.

    A control character has no place in a text string, and ``wide`` only puts
    a zero after each byte, which is UTF-16 for ASCII alone. A value holding
    either is written as the bytes a file stores it as, UTF-8 or UTF-16LE, one
    string with both; bytes are matched in the case written.
    """
    if _is_plain(value):
        return f'"{_escape_yara(value)}" {_YARA_STRING_MODIFIERS}'
    encoded = [raw.hex(" ").upper() for raw in _in_both_encodings(value)]
    return f"{{ ( {' | '.join(encoded)} ) }}"


def _yara_own_text(text: str, wide: bool | None) -> str:
    """A text of the file as a rule's string: exactly its characters, in the encoding it stands
    in (``wide``), or in both where nothing says which.

    ``wide`` puts a zero after each byte, which is UTF-16 for ASCII alone, so any
    other text is written as its bytes.
    """
    if not text.isascii():
        encoded = [raw.hex(" ").upper() for raw in _in_both_encodings(text)]
        return f"{{ {encoded[wide] if wide is not None else f'( {encoded[0]} | {encoded[1]} )'} }}"
    escaped = "".join(
        c if " " <= c <= "~" and c not in '"\\' else f"\\{c}" if c in '"\\' else f"\\x{ord(c):02x}"
        for c in text
    )
    modifiers = "ascii wide" if wide is None else "wide" if wide else "ascii"
    return f'"{escaped}" {modifiers}'


def _yara_registry_string(path: str) -> str:
    """A registry path as one string that matches it under every name its hive has.

    A file writes ``HKCU`` as often as ``HKEY_CURRENT_USER``. The names stand
    in one alternation (``dedupe.hive_names``), so a file holding several of
    them still holds one value for the rule's ``N of``. The string is a regular
    expression with every character of the path that is no ASCII letter or
    digit written as its bytes, so nothing in it is read as syntax. ``wide``
    is UTF-16 for ASCII alone, so a path outside plain ASCII is written out in
    UTF-8 and in UTF-16LE. Either way an ASCII letter matches in any case, as
    Windows reads a key, and any other letter in the case written. A path that
    opens with no hive is any other value (:func:`_yara_string`). The control
    set of a path under one has two spellings too (:func:`_yara_control_set_string`).
    """
    names, rest = hive_names(path)
    control_set = split_at_control_set(rest)
    if control_set is not None and (not names or names[0] == "HKEY_LOCAL_MACHINE"):
        return _yara_control_set_string(names, control_set[0], control_set[2])
    if not names:
        return _yara_string(path)
    if not _is_plain(rest):
        hives_in_each = zip(*(_in_both_encodings(name) for name in names), strict=True)
        forms = [
            f"({'|'.join(map(_yara_literal, hives))}){_yara_literal(under)}"
            for hives, under in zip(hives_in_each, _in_both_encodings(rest), strict=True)
        ]
        return f"/({'|'.join(forms)})/ nocase"
    hives = "|".join(_yara_literal(name.encode("ascii")) for name in names)
    return f"/({hives}){_yara_literal(rest.encode('ascii'))}/ {_YARA_STRING_MODIFIERS}"


def _yara_control_set_string(names: list[str], before: str, after: str) -> str:
    """:func:`_yara_registry_string` of a path under a control set.

    ``before`` and ``after`` are what stands on either side of the set, which a
    file writes as ``CurrentControlSet`` or by its number: the string matches
    both. ``names`` is empty for a path that opens with no hive.
    """
    forms = []
    for wide in (False, True):
        opened, start, rest = (
            [_yara_literal(_in_both_encodings(text)[wide]) for text in texts]
            for texts in (names, [before], [after])
        )
        selected, numbered = (
            _yara_literal(_in_both_encodings(text)[wide])
            for text in (CURRENT_CONTROL_SET, "ControlSet")
        )
        digits = r"([0-9]\x00)+" if wide else "[0-9]+"
        hives = f"({'|'.join(opened)})" if opened else ""
        forms.append(f"{hives}{start[0]}({selected}|{numbered}{digits}){rest[0]}")
    if _is_plain(after):
        return f"/{forms[0]}/ {_YARA_STRING_MODIFIERS}"
    return f"/({'|'.join(forms)})/ nocase"


def _is_plain(value: str) -> bool:
    """Whether a rule's text can say ``value``: printable ASCII and tabs alone."""
    return all(" " <= char <= "~" or char == "\t" for char in value)


def _in_both_encodings(text: str) -> tuple[bytes, bytes]:
    """The bytes a file stores ``text`` as: UTF-8 and UTF-16LE."""
    return text.encode("utf-8", "surrogatepass"), text.encode("utf-16-le", "surrogatepass")


def _yara_literal(raw: bytes) -> str:
    """Bytes as a regular expression that matches them alone: letters and digits, else ``\\xNN``."""
    return "".join(
        chr(byte) if chr(byte).isascii() and chr(byte).isalnum() else f"\\x{byte:02x}"
        for byte in raw
    )


def _escape_yara(value: str) -> str:
    """Escape backslash + double quote, drop control chars (0x00-0x1F)."""
    # Drop control chars first so we never embed raw newlines.
    cleaned = "".join(c for c in value if c >= " " or c in "\t")
    return cleaned.replace("\\", "\\\\").replace('"', '\\"')


def _safe_rule_name(value: str) -> str:
    safe = _SAFE_RULE_NAME_RE.sub("_", value)
    safe = safe.strip("_") or "Sample"
    return safe[:64]


def _compile_yara(body: str) -> tuple[Any, str | None]:
    """The compiled rules and no error, or none and why they did not compile.

    The engine itself refuses an include, not only the way the template is
    written: an include opens a file at compile time, and its error names it.
    """
    if not _YARA_AVAILABLE or yara is None:
        return None, "yara-python not installed; rule body not validated"
    try:
        return yara.compile(source=body, includes=False), None
    except Exception as exc:  # noqa: BLE001 - yara.Error not always importable
        return None, f"yara.compile failed: {exc}"


def _unreadable(path: str) -> str | None:
    """Why the engine could not read the file at ``path``, without the path, or ``None``.

    Asked before the engine maps the file, so a directory or a device is never
    handed to it, and each answer is the system's own word for the error.
    """
    try:
        status = os.stat(path)
    except OSError as exc:
        return exc.strerror or type(exc).__name__
    except ValueError as exc:  # a path the system refuses to look up, such as one holding a NUL
        return str(exc) or type(exc).__name__
    if stat.S_ISDIR(status.st_mode):
        return os.strerror(errno.EISDIR)
    if not stat.S_ISREG(status.st_mode):
        return "not a regular file"
    if not os.access(path, os.R_OK):
        return os.strerror(errno.EACCES)
    return None


def _refused(exc: Exception, path: str, seconds: int) -> str:
    """Why the engine stopped the check's scan, never naming the sample's path.

    ``seconds`` is the check's budget as the operator set it.
    """
    if isinstance(exc, getattr(yara, "TimeoutError", ())):
        return NOT_CHECKED_TIMED_OUT.format(seconds=seconds)
    message = str(exc)
    for opening, said in _ENGINE_FILE_REFUSALS.items():
        if message.startswith(opening):
            return NOT_CHECKED_UNREAD.format(why=said)
    # Any other message that names the path, quoted as the engine writes it
    # today or bare, is said with "the sample" in its place.
    message = message.replace(f'"{path}"', "the sample").replace(path, "the sample")
    return NOT_CHECKED_REFUSED.format(why=f"{type(exc).__name__}: {message}")


def _run_on_sample(
    rendered: _YaraSources, slots: list[str], sample: OwnSample | None
) -> _SampleCheck:
    """The draft checked against the sample it was drafted from, or why it was not.

    The probe ruleset rendered beside the draft is compiled by the same engine
    and scanned, in the engine's fast mode and within the check's budget, over
    the file the run analysed, which the engine maps read-only where it lies.
    ``matches`` is the whole-condition reporter's answer and ``matched_by`` the
    clauses whose reporters held: both are the engine's, and nothing here
    recomputes the draft's threshold. Every string the draft declares is listed
    with the offset of its probe rule's match, or none, whether the condition
    held or not, and so is each value asked for beside them.

    A probe string's rule names it alone, so the fast mode stops it at its
    first match: the engine lists one match per string however often a hostile
    sample repeats it, and the scan stays linear in the sample. The draft,
    whose ``N of them`` the fast mode cannot cut short, is never scanned.

    The engine is asked first whether it folds case
    (``core.ctype_locale.yara_case_folding_problem``). Where it does not, as
    under a locale whose ``tolower`` leaves a capital I alone, its ``nocase``
    answers would be wrong, and the draft is not checked rather than said to
    miss its sample.
    """
    folding = ctype_locale.yara_case_folding_problem()
    if folding is not None:
        return _SampleCheck(not_checked=folding)
    if sample is None:
        return _SampleCheck(not_checked=NOT_CHECKED_NO_SAMPLE)
    path = str(sample.path or "").strip()
    if not path:
        return _SampleCheck(not_checked=NOT_CHECKED_NO_PATH)
    budget = sample.budget_seconds
    if budget is None:
        return _SampleCheck(not_checked=NOT_CHECKED_NO_BUDGET)
    left = int(budget - sample.spent_seconds)
    if sample.spent_seconds and left < 1:
        return _SampleCheck(not_checked=NOT_CHECKED_NO_TIME.format(seconds=budget))
    unreadable = _unreadable(path)
    if unreadable is not None:
        return _SampleCheck(not_checked=NOT_CHECKED_UNREAD.format(why=unreadable))
    probe, error = _compile_yara(rendered.probe)
    if probe is None:
        return _SampleCheck(not_checked=NOT_CHECKED_PROBE.format(why=error))

    held: dict[str, bool] = {}
    first: dict[str, int] = {}
    opens: dict[str, bytes] = {}

    def _answer(rule: dict[str, Any]) -> int:
        name = str(rule.get("rule") or "")
        held[name] = bool(rule.get("matches"))
        low = min(
            (
                (int(instance.offset), bytes(instance.matched_data[:4]))
                for string in rule.get("strings") or []
                for instance in string.instances
            ),
            default=None,
        )
        if low is not None:
            first[name] = low[0]
            opens[name] = low[1]
        return int(yara.CALLBACK_CONTINUE)

    if sample.on_open is not None:
        sample.on_open()
    try:
        probe.match(
            filepath=path,
            timeout=max(1, left),
            fast=True,
            callback=_answer,
            which_callbacks=yara.CALLBACK_ALL,
        )
    except Exception as exc:  # noqa: BLE001 - the engine's refusal is the reason said
        return _SampleCheck(not_checked=_refused(exc, path, budget))
    if _PROBE_WHOLE not in held:
        return _SampleCheck(not_checked=NOT_CHECKED_NO_ANSWER)
    matched_by = [part for part in rendered.parts if held.get(f"{_PROBE_PART}{part}")]
    strings = [
        SampleString(identifier=slot, offset=first.get(name))
        for name, slot in zip(rendered.string_rules, slots, strict=True)
    ]
    logger.info(
        "detection_signatures: the YARA draft checked against its sample: matches=%s, "
        "by=%s, %d of %d string(s) found.",
        "yes" if held[_PROBE_WHOLE] else "no",
        ",".join(matched_by) or "nothing",
        sum(1 for item in strings if item.offset is not None),
        len(strings),
    )
    return _SampleCheck(
        matches=held[_PROBE_WHOLE],
        matched_by=matched_by,
        strings=strings,
        asked=tuple(first.get(name) for name in rendered.asked_rules),
        opens=tuple(opens.get(name, b"") for name in rendered.asked_rules),
    )


# ---------------------------------------------------------------------------
# Sigma
# ---------------------------------------------------------------------------


def _build_sigma(report: MalwareReport) -> list[DetectionRule]:
    """Build the Sigma drafts: one per log source with a whole value a log records.

    A Sigma selection is a value too, and it is held to the drafts' rule
    (:func:`sigma_admits`): a registry key or an image path is selected on only
    when the IOC table publishes it or a sandbox watched it. Persistence an
    analyst listed selects nothing: it is printed in §5.4 as assessed and is an
    ``analyst`` row the table refuses, the analyst's reading and not a value
    this run publishes. A sandbox's signature names and descriptions select
    nothing either: they are the sandbox's reading of what it saw, a field of
    no log, and a rule over them matched no event; the rule's description names
    them. A selection value is whole, never cut: a cut value matches no log.

    The first draft selects registry keys and images (``registry_event``, else
    ``process_creation``). A host value the analysis states that the IOC table
    publishes (source ``analysis``) is selected in the log that records its
    kind, one draft per log source (:func:`_stated_drafts`): a registry key or
    value in the first draft; a file and a folder in ``file_event``; a stream
    in ``create_stream_hash``; a scheduled task in the Security log's event
    4698; a named pipe in ``pipe_created``. A mutex no Windows log records
    gets none; a service, which is published only where the program's own code holds
    the command that creates it (``stated_host_values.stated_refusal``), is
    selected on in none; and
    a generic name never forms a selection. Every selection holds only values that stand
    alone (:func:`selection_specific`). With no value left to select on there
    is no Sigma draft, and the report says why (:func:`drafts_not_built`).
    """
    return [
        _sigma_rule(
            report,
            draft.suffix,
            draft.logsource,
            draft.selections,
            draft.sources,
            signatures=None if draft.suffix else _collect_signature_names(report),
            observed=draft.observed,
            open_ended=draft.open_ended,
            left_out=draft.left_out,
            files_left_out=draft.files_left_out,
            events_left_out=draft.events_left_out,
            registry_values=draft.registry_values,
            registry_open=draft.registry_open,
            without_event=list(draft.without_event.values()),
            values=draft.values,
            a_run_is_recorded=draft.a_run_is_recorded,
        )
        for draft in _sigma_drafts(report)[0]
    ]


def _sigma_rule(
    report: MalwareReport,
    suffix: str,
    logsource: dict[str, str],
    selections: dict[str, dict[str, Any]],
    sources: list[str],
    *,
    signatures: list[str] | None = None,
    observed: list[str] | None = None,
    open_ended: list[str] | None = None,
    left_out: list[tuple[str, str]] | None = None,
    files_left_out: list[tuple[str, str]] | None = None,
    events_left_out: list[tuple[str, str]] | None = None,
    registry_values: Collection[str] = (),
    registry_open: Collection[str] = (),
    without_event: list[tuple[str, Basis]] | None = None,
    values: int = 0,
    a_run_is_recorded: bool = True,
) -> DetectionRule:
    """One Sigma draft over one log source; ``suffix`` names a draft after the first.

    ``observed`` names each selected value only a further detonation observed,
    with the detonation and its launch; the description says them after
    everything else it says, and YAML sets them as it sets any text.
    ``open_ended`` is each selected value the run holds only inside a longer
    run of text: its end is not certain, and the description says so.
    ``left_out`` is each value narrowing took out of the draft, with why: kept
    on the record and not printed. ``files_left_out`` is each file
    no rule over the creation of files selects, with why (``file_acts``): kept
    likewise, and counted by why at the end of the description, as
    ``events_left_out``, every other value the record gives a reason against, is.
    ``without_event`` is each selected value no event of a run was read of,
    with what it rests on, which the description and the report say.
    """
    sha256 = report.identity.hashes.sha256
    family = _rule_name_seed(report)
    safe_name = _rule_name_component(report)
    seed = sha256 + (f":{suffix}" if suffix else "")
    rule_id = str(uuid.UUID(bytes=hashlib.sha256(seed.encode()).digest()[:16]))

    # The techniques that name a value selected, read before it is escaped.
    tags = _sigma_tags(report, _selected_values(selections))
    selections = _registry_as_logged(selections, registry_values, registry_open)
    # Every value is matched as the literal it is: Sigma's wildcards escaped.
    selections = {
        name: {
            field_name: (
                [sigma_literal(item) for item in values]
                if isinstance(values, list)
                else sigma_literal(values)
                if isinstance(values, str)
                else values
            )
            for field_name, values in selection.items()
        }
        for name, selection in selections.items()
    }
    selection_keys = [key for key in selections if key.startswith("selection_")]
    condition = "1 of selection_*" if len(selection_keys) > 1 else selection_keys[0]
    # The report's sample lookups that declare they apply to the Sigma draft
    # (``reporting.reference_urls``' ``sigma``; the shipped VirusTotal lookup).
    lookups = [ref.url for ref in report.references if ref.sigma]

    rule_dict: dict[str, Any] = {
        "title": f"Malspark AutoGen - {family}"
        + (f" ({_STATED_TITLES[suffix]})" if suffix else ""),
        "id": rule_id,
        "status": "experimental",
        "description": f"Auto-generated for sha256 {sha256[:12]}"
        + _signatures_named(signatures or [])
        + _open_ended_named(open_ended or [])
        + _observed_named(observed or [])
        + _without_event_named(without_event or [], a_run_is_recorded)
        + _files_named(files_left_out or [])
        + _events_named(events_left_out or []),
        "author": "Malspark Auto-Generator",
        # Written as the Sigma specification writes a date: 2026-01-31.
        "date": report.generated_at.date(),
        **({"references": lookups} if lookups else {}),
        "logsource": logsource,
        "detection": {**selections, "condition": condition},
        "falsepositives": ["Legitimate software installers", "Unknown"],
        "level": "high",
        **({"tags": tags} if tags else {}),
    }

    body = yaml.safe_dump(rule_dict, sort_keys=False, default_flow_style=False)
    compile_error = _validate_sigma(body)

    return DetectionRule(
        kind="sigma",
        name=f"Malspark_AutoGen_Sigma_{safe_name}" + (f"_{suffix}" if suffix else ""),
        body=body,
        source_evidence=sources,
        compile_error=compile_error,
        values_left_out=[
            ValueLeftOut(value=value, why=why)
            for value, why in [
                *(left_out or []),
                *(files_left_out or []),
                *(events_left_out or []),
            ]
        ],
        no_event_read=without_event_words(
            [basis for _, basis in without_event or []], values, a_run_is_recorded
        ),
    )


def _registry_as_logged(
    selections: dict[str, dict[str, Any]],
    values_named: Collection[str],
    unended: Collection[str] = (),
) -> dict[str, dict[str, Any]]:
    """``selections`` with each registry path matched as a log ends it.

    An event of a value ends in the value's name and one of a key in the key's, so
    ``\\Run\\r`` is no part of ``\\Run\\reader``; what lies under a selected key follows
    it behind a separator. ``values_named`` are the folded paths that name a value,
    under which nothing lies. ``unended`` are the ones no read marks the end of: the name
    may go on, so an event is only known to hold them.
    """
    paths = selections.get("selection_registry", {}).get("TargetObject|contains")
    if not paths:
        return selections
    out: dict[str, dict[str, Any]] = {}
    for name, selection in selections.items():
        if name != "selection_registry":
            out[name] = selection
            continue
        ended = [path for path in paths if path.lower() not in unended]
        held = [path for path in paths if path.lower() in unended]
        if ended:
            out[name] = {"TargetObject|endswith": ended}
        if held:
            open_name = "selection_registry_open" if ended else name
            out[open_name] = {"TargetObject|contains": held}
        keys = [f"{path}\\" for path in ended if path.lower() not in values_named]
        if keys:
            out["selection_registry_key"] = {"TargetObject|contains": keys}
    return out


def sigma_literal(value: str) -> str:
    """``value`` as a Sigma value that matches it literally.

    Sigma reads ``*`` and ``?`` as wildcards and a backslash as escaping the
    character after it when that is a wildcard or a backslash; each is
    written escaped, and every other character as it is. One pass.
    """
    out: list[str] = []
    for at, char in enumerate(value):
        if char in "*?":
            out.append("\\" + char)
        elif char == "\\" and at + 1 < len(value) and value[at + 1] in "*?\\":
            out.append("\\\\")
        else:
            out.append(char)
    return "".join(out)


# Each selected value as shown, with the marks of every row reducing to it,
# by its selection and its value folded to lower case.
_Held = dict[tuple[str, str], tuple[str, list[ObservedIn]]]


@dataclass(frozen=True)
class _SigmaDraft:
    """One Sigma draft over the values of the kinds one log records."""

    suffix: str
    logsource: dict[str, str]
    selections: dict[str, dict[str, Any]]
    sources: list[str]
    # ``<value>: observed in detonation 2, …`` for each selected value only a
    # further detonation observed (:func:`_later_only`).
    observed: list[str] = field(default_factory=list)
    # Each selected value the analysis states that its entries hold only inside a
    # longer run of text (``stated_host_values.ends_not_marked``).
    open_ended: list[str] = field(default_factory=list)
    # Each selected value's source line, as ``sources`` holds it, and what it
    # was read from (:data:`_Held`), by its selection and folded value.
    picked: dict[tuple[str, str], str] = field(default_factory=dict)
    held: _Held = field(default_factory=dict)
    # Each value narrowing took out of the draft, with why (:func:`selection_specific`).
    left_out: list[tuple[str, str]] = field(default_factory=list)
    # Each file the record gives a reason against, with why
    # (``file_acts``); on the first draft built where no file is selected on.
    files_left_out: list[tuple[str, str]] = field(default_factory=list)
    # The form a selected value was named in where it is not the value
    # itself, by its selection and folded value: what a reason is true of.
    stated: dict[tuple[str, str], str] = field(default_factory=dict)
    # The selected registry paths that name a value, folded.
    registry_values: set[str] = field(default_factory=set)
    # The selected registry paths the run holds only inside a longer text, folded: where
    # they end is not known.
    registry_open: set[str] = field(default_factory=set)
    # Each value but a file's name that the record gives a reason against, with why
    # (``recorded_events``), and what each value kept without an event of a run rests on, by
    # its selection and folded value, with the value as shown.
    events_left_out: list[tuple[str, str]] = field(default_factory=list)
    without_event: dict[tuple[str, str], tuple[str, Basis]] = field(default_factory=dict)
    # How many values the draft selects on, and whether a run of the file was read.
    values: int = 0
    a_run_is_recorded: bool = True


# Each draft's name suffix, the words its title carries, and its log source.
_STATED_TITLES = {
    "file": "files",
    "stream": "alternate data streams",
    "task": "scheduled tasks",
    "pipe": "named pipes",
}
_STATED_LOGSOURCES = {
    "file": {"product": "windows", "category": "file_event"},
    "stream": {"product": "windows", "category": "create_stream_hash"},
    "task": {"product": "windows", "service": "security"},
    "pipe": {"product": "windows", "category": "pipe_created"},
}
# The IOC-table kind of each stated value a draft selects: the draft, the
# selection's name and field, and what the event writes the value as. An
# event id the selection is read under where the log source holds many. A
# service is none: the installation the code states may be another machine's
# (``stated_host_values.stated_refusal``).
_STATED_FIELDS: dict[str, tuple[str, str, str]] = {
    "path": ("file", "selection_file", "TargetFilename|endswith"),
    "folder": ("file", "selection_folder", "TargetFilename|contains"),
    "ads": ("stream", "selection_stream", "TargetFilename|endswith"),
    "scheduled_task": ("task", "selection_task", "TaskName|endswith"),
    "named_pipe": ("pipe", "selection_pipe", "PipeName"),
}
_STATED_EVENT_IDS = {"task": 4698}
_STATED_REGISTRY_KINDS = frozenset({"registry", "registry_value"})
# The most values one stated draft selects on: a published row is one
# statement of the analysis, and a table of them is bounded by
# ``stated_host_values.MAX_STATED_ROWS``.
_MAX_STATED_VALUES = 64


def _stated_rows(report: MalwareReport) -> list[Any]:
    """The published IOC-table rows of source ``analysis``, in the table's order."""
    from malspark.reporting.stated_host_values import ANALYSIS_SOURCE

    return [row for row in _published_rows(report) if row.source == ANALYSIS_SOURCE]


def _generic(row: Any) -> bool:
    """Whether a published row is a generic name, listed only (``listed_only``)."""
    from malspark.reporting.stated_host_values import listed_only

    return listed_only(row.published)


def _stated_value(kind: str, value: str) -> str:
    """What the event writes a stated value as, for its field, or ``""`` when nothing is left."""
    from malspark.reporting.stated_host_values import as_a_log_writes, past_known_folders

    text = value.strip()
    if kind in ("path", "folder"):
        text = as_a_log_writes(text)
    if kind == "path":
        tail = past_known_folders(text)
        return _printed_path(text, "\\" + tail) if tail else ""
    if kind == "folder":
        tail = past_known_folders(text).strip("\\")
        return f"\\{tail}\\" if tail else ""
    if kind == "ads":
        name = text.lstrip(":")
        return f":{name}" if name else ""
    if kind == "scheduled_task":
        name = text.replace("/", "\\").strip("\\")
        return "\\" + name if name else ""
    if kind == "named_pipe":
        name = re.sub(r"^\\\\[.?]\\pipe\\", "", text, flags=re.IGNORECASE).strip("\\")
        return "\\" + name if name else ""
    return text


def _printed_path(text: str, shortened: str) -> str:
    """``shortened``, or where the catalogue calls it every host's, the path past its drive
    and the user's own name.

    ``shortened`` is a path cut to what a log writes the same on every host
    (past its known folders, or its file name alone); where that form is a
    name Windows ships (``\\cmd.exe`` of ``%APPDATA%\\cmd.exe``), selected
    alone it matches Windows' own file. The folders the path states then
    stay, past the drive and the user's own name (``Users\\<name>``; a
    profile folder the catalogue knows, ``Users\\Public``, is no user's
    name), and past an environment name, a folder the catalogue does not say
    which of a host's it stands for. What is left may still be the name
    alone, which :func:`selection_specific` then takes out. A path the
    catalogue calls Windows' own as it is stated (``%SystemRoot%\\System32\\
    cmd.exe``) has nothing stripped: it is ``shortened``, which
    :func:`selection_specific` takes out with the catalogue's reason.
    """
    from malspark.reporting.stated_host_values import benign_catalogue

    if _not_specific("selection_file", text) or not _why_not_specific(
        "selection_file", "|contains", shortened, text
    ):
        return shortened
    catalogue = benign_catalogue()
    parts = [part for part in text.strip().strip("\"'").replace("/", "\\").split("\\") if part]
    if parts and re.fullmatch(r"[A-Za-z]:", parts[0]):
        parts = parts[1:]
    if (
        len(parts) > 2
        and parts[0].lower() == "users"
        and parts[1].lower() not in catalogue.known_folders
    ):
        parts = parts[2:]
    while parts and parts[0].lower() in catalogue.environment_folders:
        parts = parts[1:]
    return "\\" + "\\".join(parts) if parts else shortened


def _stated_drafts(report: MalwareReport, events: RunEvents) -> tuple[list[_SigmaDraft], int]:
    """The drafts over the stated values, and how many generic names were left out of them.

    Each draft holds, for each selected value, every row that reduces to it
    (``held``), which the value's further detonations are read over once the
    draft is narrowed (:func:`_sigma_drafts`). A value the record gives a reason
    against is not selected on (``recorded_events.RunEvents.standing``; of a file,
    ``file_acts.left_out_of_file_events``, since ``file_event`` selects its
    creation), and one kept without an event of a run is noted; a draft every
    value was left out of holds no selection and their reasons.
    """
    from malspark.reporting.ledger_projection import marks_of
    from malspark.reporting.stated_host_values import ends_not_marked

    drafts: dict[str, _SigmaDraft] = {}
    seen: set[tuple[str, str]] = set()
    generic = 0
    rows = _stated_rows(report)
    # Every entry behind a value, over each row that reduces to it.
    behind: dict[tuple[str, str], list[str]] = {}
    recorded: set[tuple[str, str]] = set()
    for row in rows:
        if row.kind in _STATED_FIELDS:
            key = (_STATED_FIELDS[row.kind][1], _stated_value(row.kind, row.value).lower())
            behind.setdefault(key, []).extend(row.evidence_ids)
            if row.observed_in:
                recorded.add(key)
    for row in rows:
        kind = str(row.kind or "")
        placed = _STATED_FIELDS.get(kind)
        if placed is None:
            continue
        if _generic(row):
            generic += 1
            continue
        suffix, selection, field_name = placed
        value = _stated_value(kind, row.value)
        if not value:
            continue
        if (selection, value.lower()) in seen:
            held = drafts[suffix].held.get((selection, value.lower()))
            if held is not None:
                held[1].extend(marks_of(row))
            continue
        draft = drafts.get(suffix)
        if draft is None:
            draft = _SigmaDraft(suffix, dict(_STATED_LOGSOURCES[suffix]), {}, [])
            drafts[suffix] = draft
        rests = events.standing(
            kind,
            value,
            value=row.value,
            refs=behind[(selection, value.lower())],
            source=str(row.source or ""),
            recorded=(selection, value.lower()) in recorded,
            open_ended=bool(ends_not_marked(row.published)),
        )
        if rests.left_out:
            seen.add((selection, value.lower()))
            left_out = draft.files_left_out if kind == "path" else draft.events_left_out
            left_out.append((_as_exported(row), rests.left_out))
            continue
        event = _STATED_EVENT_IDS.get(suffix)
        values = draft.selections.setdefault(
            selection, {"EventID": event} if event is not None else {}
        ).setdefault(field_name, [])
        if len(values) >= _MAX_STATED_VALUES:
            continue
        seen.add((selection, value.lower()))
        values.append(value)
        draft.sources.append(f"{kind}:{_as_exported(row)}")
        draft.picked[(selection, value.lower())] = draft.sources[-1]
        if rests.basis != "event":
            draft.without_event[(selection, value.lower())] = (_as_exported(row), rests.basis)
        draft.held[(selection, value.lower())] = (_as_exported(row), marks_of(row))
    return [drafts[s] for s in _STATED_TITLES if s in drafts], generic


def sigma_admits(report: MalwareReport) -> frozenset[str]:
    """The values a Sigma selection may name: published rows and what a sandbox watched.

    Folded to lower case. The rule, stated once: a value the IOC table
    publishes (``yes``) is the run's published indicator, and a row a sandbox
    recorded is the run's own observation of the sample, which is what a
    Sigma rule over process and registry events describes. Nothing else — a
    string sweep's row, an ``analyst`` row the table refuses, a sandbox row
    whose value a further detonation's launch text supplied
    (``launch_echo.launch_supplied_refusal``), a sandbox row named by a name
    the platform gave a member of an archive it submitted
    (``platform_names.platform_given_refusal``) — reaches a selection.
    """
    from malspark.reporting.launch_echo import launch_supplied_refusal
    from malspark.reporting.platform_names import platform_given_refusal
    from malspark.reporting.renderers.stix_renderer import (
        one_reading,
        publishes,
        writes_of_the_sample_s_tree,
    )

    def _admits(row: Any) -> bool:
        # A network row the sandbox recorded is admitted on the table's own answer:
        # a flow the report does not attribute to the sample's process tree is the
        # guest's traffic, not the sample's, until the judge keeps it — and one live
        # run drafted rules over a public resolver the guest asked.
        if publishes(row.published):
            return True
        kind, source = str(row.kind or ""), str(row.source or "")
        if source == "sandbox":
            return (
                kind not in _DRAFT_NETWORK_KINDS
                and not _another_s_autostart(report, row)
                and not launch_supplied_refusal(report, kind, row.value)
                and not platform_given_refusal(report, kind, row.value)
            )
        # A key every host has is no indicator, and what the sample's tree
        # registered under it is still the run's observation of the sample.
        return (
            source == "persistence"
            and kind == "registry"
            and _common_key(row.value)
            and writes_of_the_sample_s_tree(report, kind, row.value)
        )

    # The lookups each answer reads are built once for the table.
    with one_reading(report):
        return frozenset(row.value.strip().lower() for row in _table_rows(report) if _admits(row))


def _unplaced_autostarts(report: MalwareReport) -> int:
    """How many recorded values no draft selects for their writer (:func:`_another_s_autostart`)."""
    from malspark.reporting.renderers.stix_renderer import one_reading, publishes

    with one_reading(report):
        return sum(
            1
            for row in _table_rows(report)
            if row.source in ("sandbox", "persistence")
            and not publishes(row.published)
            and _another_s_autostart(report, row)
        )


def _another_s_autostart(report: MalwareReport, row: Any) -> bool:
    """Whether a row is a value under a key every host has that the sample's tree did not write.

    Every installed program registers itself under such a key, so a value
    there says whose it is by its writer alone.
    """
    from malspark.reporting.ledger_projection import value_key
    from malspark.reporting.renderers.stix_renderer import (
        registry_places,
        writes_of_the_sample_s_tree,
    )

    if row.kind != "registry_value":
        return False
    place = registry_places(report).get(value_key("registry", row.value))
    key = place.key if place is not None else str(row.value).rpartition("\\")[0]
    return _common_key(key) and not writes_of_the_sample_s_tree(report, row.kind, row.value)


# The spellings of a registry hive a run writes: a sandbox's short name, the
# long name, the kernel path (a user hive with its SID), and the placeholder
# of an unread hive (``UNKNOWN``, written by ``_registry_full_path``; a text
# cannot tell it from a key whose first step is literally ``Unknown``, a
# stated and theoretical residual, since a real key opens with a hive).
_USER_SID = r"(?:\\(?:s-1-[0-9-]+(?:_classes)?|\.default))?"
_HIVE_PREFIX_RE = re.compile(
    r"^\\*(?:registry\\machine"
    rf"|registry\\user{_USER_SID}"
    r"|hkey_(?:local_machine|current_user|classes_root|current_config)"
    rf"|(?:hkey_users|hku){_USER_SID}"
    r"|hklm|hkcu|hkcr|hkcc|unknown)(?:\\|$)",
    re.IGNORECASE,
)
# The value name the IOC table writes after a key: ``<key> (<value name>)``.
_VALUE_NAME_SUFFIX_RE = re.compile(r" \([^()]*\)$")


# Every hive prefix a key opens with, as one anchored match of the repeated
# prefix: read in one pass, so a text of many prefixes costs its length once.
_HIVE_PREFIXES_RE = re.compile(r"^(?:" + _HIVE_PREFIX_RE.pattern.removeprefix("^") + r")+", re.I)


def hiveless_key(value: Any, *, value_suffix: bool = True) -> str:
    """A registry path without its hive, in the case written; the IOC table's suffix too.

    A numbered control set is written as the selected one
    (``dedupe.selected_control_set``), as an event log writes it.

    Every hive prefix the key opens with is stripped, so a key a sandbox
    wrote in long form under a short-name prefix (``HKCU\\HKEY_CURRENT_USER\\...``)
    reads as the key; the prefixes are read by one anchored match, in time
    linear in the text. ``value_suffix`` also strips the trailing
    `` (<value name>)`` the IOC table writes after a key: true for a row of
    that table, false for a key read as written (``Vendor App (x86)`` is a key
    name). A value that is not a registry path passes through.
    """
    text = str(value or "").strip().replace("/", "\\")
    if value_suffix:
        text = _VALUE_NAME_SUFFIX_RE.sub("", text)
    return _HIVE_PREFIXES_RE.sub("", selected_control_set(text), count=1).strip("\\")


# The name this module's own callers read it by.
_hiveless_key = hiveless_key


def _registry_form(value: Any) -> str:
    """One form of a value for comparison: lower case, no hive, no trailing value name.

    A sandbox writes ``HKCU`` and a key, or the key in long or kernel form;
    the IOC table writes the key and the value name; an analyst may write
    ``HKEY_CURRENT_USER\\...``: the same key, read the same way on both sides
    of the comparison.
    """
    return _hiveless_key(value).lower()


def _admitted_value(value: Any, admitted: frozenset[str]) -> bool:
    """Whether ``value`` is admitted, both sides read in :func:`_registry_form`."""
    text = _registry_form(value)
    return bool(text) and text in admitted


def _collect_registry_targets(
    report: MalwareReport, admitted: frozenset[str]
) -> tuple[list[str], set[str]]:
    """Registry paths worth a Sigma selection, from wherever the run recorded them, and
    those of them that name a value, folded.

    Registry writes reach the report two ways now: a sandbox view that lists
    them, and a persistence entry an analyst wrote down after reading the call
    itself. Both are the same fact, and a rule generated from only the first
    would be silent on every run where the analyst is the one who saw it.
    Every admitted path is kept: admission is asked of each before anything
    is collected, and no count cuts the list.
    """
    out: list[str] = []
    seen: set[str] = set()
    values: set[str] = set()

    def _add(at: str, called: str | None) -> None:
        # A record that names a value is admitted as that value: another
        # process's autorun stands under the same Run key. Its key is
        # selected beside it only where it is admitted itself.
        key, name, path = registry_record(at, called)
        if name:
            _select(key, "")
        if _admitted_value(path, admitted):
            _select(key, name, asked=False)

    def _select(key: str, name: str, *, asked: bool = True) -> None:
        if asked and not _admitted_value(key, admitted):
            return
        # Without its hive: Sysmon logs a user hive as ``HKU\\<SID>\\...``, so
        # a selection naming ``HKCU`` would match no event; the key with a
        # leading separator matches every hive and SID it is written under.
        target = "\\" + _hiveless_key(key) + (f"\\{name}" if name else "")
        if name:
            values.add(target.lower())
        if target.lower() in seen:
            return
        seen.add(target.lower())
        out.append(target)

    if report.dynamic is not None:
        for reg in report.dynamic.registry_mods:
            _add(_registry_full_path(reg), reg.value_name)
    for mech in report.persistence:
        if mech.kind in _REGISTRY_PERSISTENCE_KINDS:
            _add(mech.target, mech.value_name)
    return out, values


def _registry_full_path(reg: RegistryMod) -> str:
    """The sandbox's key, with its hive prefixed only when the key names none."""
    from malspark.reporting.ledger_projection import _hive_of

    if not reg.key or _hive_of(reg.key) != "UNKNOWN":
        return reg.key
    return f"{reg.hive}\\{reg.key}"


# The persistence kinds whose target is a registry key, never an image.
_REGISTRY_PERSISTENCE_KINDS = frozenset(
    {"registry_run", "image_hijack", "appinit_dll", "winlogon_helper"}
)


def _common_key(key: str) -> bool:
    """Whether the catalogue calls a registry key one every installation has (``benign_reason``)."""
    from malspark.reporting.stated_host_values import benign_reason

    kind = _selection_kind("selection_registry")
    return kind is not None and bool(benign_reason(kind, key))


def _written_under_a_common_key(reg: RegistryMod) -> bool:
    """Whether a sandbox's record is a write under a key every installation has."""
    key = registry_record(_registry_full_path(reg), reg.value_name)[0]
    return reg.operation in ("create", "modify") and _common_key(key)


def _persistence_image_source(mech: PersistenceMechanism, admitted: frozenset[str]) -> str:
    """The admitted value an image is read from: the payload, else a target that is a file.

    The payload is what runs (``models.PersistenceMechanism``): admitted on its
    own row, or as the data registered under an admitted key every
    installation has: that data is what makes the record the sample's. A
    registry key is where it is registered, and a key's last component
    selected as an image matches no process event; so a registry target, by
    its kind or by its hive, is never one.
    """
    key, _name, path = registry_record(mech.target, mech.value_name)
    if mech.payload and (
        _admitted_value(mech.payload, admitted)
        or (_common_key(key) and _admitted_value(path, admitted))
    ):
        return mech.payload
    target = mech.target or ""
    if (
        target
        and mech.kind not in _REGISTRY_PERSISTENCE_KINDS
        and not _HIVE_PREFIX_RE.match(target.strip().replace("/", "\\"))
        and _admitted_value(target, admitted)
    ):
        return target
    return ""


# A program's file name in a path or a command line. It starts where a part of
# the path starts: a part that holds none is read once, not from each character.
_IMAGE_RE = re.compile(r"(?<![^\\/])([^\\/]+\.(?:exe|dll|bat|ps1|vbs|js))", re.IGNORECASE)

# The end of the name of a script or a library, which another program runs: no
# process has that name.
_RUN_BY_ANOTHER_RE = re.compile(r"\.(?:dll|bat|ps1|vbs|js)$", re.IGNORECASE)


def _named_paths(data: str) -> list[str]:
    """Each program and file path a persistence payload or a value's data names, in order.

    Read by :func:`data_words`: each word that names a file, never a URL nor
    a switch, and the rooted path a switch carries (``/i:C:\\x\\a.sct``).
    """
    from malspark.schemas.sandbox_report import FILE_NAME_END_RE

    words = [
        carried.group(1) if (carried := _SWITCH_PATH_RE.match(word)) else word
        for word in data_words(data)
    ]
    return [
        word
        for word in words
        if "://" not in word
        and not word.startswith(("-", "/"))
        and FILE_NAME_END_RE.search(word) is not None
    ]


# What a rooted path begins with: a drive, an environment name, a share.
_ROOTED_RE = re.compile(r"[A-Za-z]:[\\/]|%[^%\s]+%|\\\\")
# A switch and the rooted path it carries after its ``:`` or ``=``.
_SWITCH_PATH_RE = re.compile(rf"[-/]{{1,2}}[^-/\\:=][^/\\:=]*[:=]((?:{_ROOTED_RE.pattern}).*)")
# A run of characters between white space.
_SPACED_RE = re.compile(r"\S+")


def data_words(data: str) -> list[str]:
    """The words of a payload or a written value's data, each path whole, without its quotes.

    The rule drafter's own reading: the words the reader of a command line
    gives (``sandbox_report.command_line_paths``, a quoted path whole), with
    an unquoted program whose path holds a space read as one word
    (:func:`_unquoted_program`). The sandbox's check of which process runs
    the submitted file reads a command line its own way.
    """
    from malspark.schemas.sandbox_report import command_line_paths

    text = str(data or "").lstrip()
    program = _unquoted_program(text)
    return ([program] if program else []) + command_line_paths(text[len(program) :])


def _unquoted_program(text: str) -> str:
    """The program an unquoted command line names where a space is in its path, or ``""``.

    Where the first word begins a rooted path (a drive, an environment name,
    ``\\\\``), the words are joined by the spaces between them until one ends
    in a file name (before a comma, which ends a rundll32-style entry): that
    run is the program. The first word stands alone (``""``, the line read
    word by word) where it names a file itself, at a quote, at a switch
    (``/…``, ``-…``), at a word that begins another rooted path, and where it
    is, with the loader's default extension (``.exe``), a program Windows
    ships in its own folder (``%windir%\\system32\\cmd /c x.bat``, asked of
    the catalogue whole: ``C:\\Program Files\\cmd tools`` opens a folder
    named like one); and where no word ends in a file name.
    """
    from malspark.schemas.sandbox_report import FILE_NAME_END_RE

    if not _ROOTED_RE.match(text):
        return ""
    for match in _SPACED_RE.finditer(text):
        word = match.group(0)
        if '"' in word or (
            match.start() and (word.startswith(("/", "-")) or _ROOTED_RE.match(word))
        ):
            return ""
        head = word.partition(",")[0]
        if FILE_NAME_END_RE.search(head):
            return text[: match.start() + len(head)] if match.start() else ""
        if not match.start() and _not_specific("selection_payload", f"{head}.exe"):
            return ""
    return ""


def _file_value(word: str, *, rooted: bool) -> str:
    """What an event writes a path the data names as: its file name, after a separator where
    the data writes it under a folder or ``rooted``; past its drive and the user's own name
    where that name alone is one Windows ships (:func:`_printed_path`). Not ``rooted``, it
    is a piece of the data as the data writes it."""
    from malspark.reporting.stated_host_values import as_a_log_writes

    text = as_a_log_writes(word)
    name = re.split(r"[\\/]", text)[-1]
    value = _printed_path(text, ("\\" if rooted or name != word else "") + name)
    return value if rooted else _as_the_data_writes(word, value)


def _as_the_data_writes(word: str, value: str) -> str:
    """``value``, whose components end the path ``word``, with the separators ``word`` writes
    between them, a repeated one included, and none before them that ``word`` does not hold."""
    parts = value.split("\\")
    at = word.rfind(parts[-1])
    end = at + len(parts[-1])
    for part in reversed(parts[:-1]):
        if not part:
            # What opens the value: one separator, where the data writes any.
            return word[at - 1 if at and word[at - 1] in "\\/" else at : end]
        while at and word[at - 1] in "\\/":
            at -= 1
        at -= len(part)
    return word[at:end]


def _written_data(report: MalwareReport, admitted: frozenset[str]) -> list[str]:
    """The data a sandbox recorded written under an admitted key every installation has:
    the payload such a write registers."""
    if report.dynamic is None:
        return []
    return [
        reg.new_value
        for reg in report.dynamic.registry_mods
        if reg.new_value
        and _written_under_a_common_key(reg)
        and _admitted_value(registry_record(_registry_full_path(reg), reg.value_name)[2], admitted)
    ]


@dataclass
class _Registered:
    """What persistence registers, as each log source's draft selects it.

    Each program, as the process's image ends with it and as the data holds
    it (``""`` for a target that is a file, which no data holds), and each
    further path, as the data holds it; with the form each was named in.
    """

    images: list[tuple[str, str, str]] = field(default_factory=list)
    paths: list[tuple[str, str]] = field(default_factory=list)

    def image(self, image: str, held: str, word: str) -> None:
        self.images.append((image, held, word))

    def path(self, held: str, word: str) -> None:
        self.paths.append((held, word))

    def selections(
        self, category: str
    ) -> tuple[dict[str, dict[str, Any]], dict[tuple[str, str], str], list[tuple[str, str]]]:
        """The selections of the first draft over ``category``, the form each value was named
        in (by its selection and folded value), and each value no field of it holds.

        A process creation records the program as its ``Image`` and the data
        it runs as its ``CommandLine``; a script or a library is run by another
        program, so no process has its name and the command line holds it. A
        registry event's ``Image`` is the process that wrote the value, never
        the program the value names: a program read from the data is selected
        where the event records the data (``Details``), and a program no data
        holds is in no field of it.
        """
        named: dict[tuple[str, str], str] = {}
        images: list[str] = []
        held: list[str] = []
        unheld: list[tuple[str, str]] = []

        def _put(selection: str, into: list[str], value: str, word: str) -> None:
            if (selection, value.lower()) not in named:
                named[(selection, value.lower())] = word
                into.append(value)

        for image, data, word in self.images:
            if category == "process_creation" and _RUN_BY_ANOTHER_RE.search(image):
                _put("selection_payload", held, data or image, word)
            elif category == "process_creation":
                _put("selection_persistence", images, image, word)
            elif data:
                _put("selection_payload", held, data, word)
            else:
                unheld.append((image, NO_FIELD_REASON))
        for data, word in self.paths:
            _put("selection_payload", held, data, word)
        selections: dict[str, dict[str, Any]] = {}
        if images:
            selections["selection_persistence"] = {"Image|endswith": images}
        if held:
            selections["selection_payload"] = {_PAYLOAD_FIELDS[category]: held}
        return selections, named, unheld


# Why a program is left out of a registry event's draft that no data holds.
NO_FIELD_REASON = (
    "no field of a registry event holds it: the event's Image is the process that wrote "
    "the value, not the program it registers"
)


def _collect_persistence_images(
    persistence: list[PersistenceMechanism],
    admitted: frozenset[str],
    written: tuple[str, ...] = (),
) -> _Registered:
    """The images and the further paths a draft selects from what persistence registers.

    The data (a payload, a written value's data) is read for every path it
    names (:func:`_named_paths`), each asked with its folder: a first word
    that names a program of the sample's own is the process's image and all
    the data says; a program Windows ships is never selected alone, and each
    further path the data names is selected in the field that records the
    data (:func:`_sigma_drafts`). Data naming no file selects nothing. A
    target that is a file is its file name.
    """
    out = _Registered()
    texts: list[tuple[str, bool]] = []
    for mech in persistence:
        text = _persistence_image_source(mech, admitted)
        if text:
            texts.append((text, text == mech.payload))
    texts.extend((data, True) for data in written)
    for text, data in texts:
        if not data:
            # Pull a trailing executable name if present.
            match = _IMAGE_RE.search(text)
            image = (
                "\\" + match.group(1)
                if match
                else text
                if text.startswith("\\")
                else "\\" + text.lstrip("/").split("/")[-1]
            )
            out.image(image, "", text)
            continue
        words = data_words(text)
        files = _named_paths(text)
        if files and words[0] == files[0] and _IMAGE_RE.fullmatch(re.split(r"[\\/]", files[0])[-1]):
            image = _file_value(files[0], rooted=True)
            out.image(image, _file_value(files[0], rooted=False), files[0])
            if not _why_not_specific("selection_persistence", "Image|endswith", image, files[0]):
                continue
            files = files[1:]
        for word in files:
            out.path(_file_value(word, rooted=False), word)
    return out


def _sigma_values(report: MalwareReport) -> tuple[list[str], _Registered, _Held, set[str]]:
    """The registry keys, and the images and paths persistence registers, a Sigma draft
    selects on, each admitted and whole.

    Third, each selected key with the marks of every record of it
    (:data:`_Held`), which the keys only a further detonation observed are read
    from (:func:`_observed_values`): a key the sandbox's or a persistence
    record of the job's own detonation gives is the job's own. Fourth, the
    selected paths that name a registry value, folded.
    """
    from malspark.reporting.ledger_projection import FIRST_DETONATION, marks_of

    admitted = frozenset(_registry_form(item) for item in sigma_admits(report))
    targets, values = _collect_registry_targets(report, admitted)
    own = [ObservedIn(detonation=FIRST_DETONATION)]
    observed: dict[str, tuple[str, list[ObservedIn]]] = {
        target.lower(): (target, list(own)) for target in targets
    }
    # A registry key or value the analysis states that the run publishes,
    # unless it is a generic name; after the sandbox's and the persistence
    # records', once each.
    held = {target.lower() for target in targets}
    for row in _stated_rows(report):
        if row.kind not in _STATED_REGISTRY_KINDS or _generic(row):
            continue
        target = "\\" + _hiveless_key(row.value, value_suffix=False)
        if target == "\\":
            continue
        if row.kind == "registry_value":
            values.add(target.lower())
        if target.lower() in observed:
            observed[target.lower()][1].extend(marks_of(row))
        if target.lower() not in held and len(held) < _MAX_STATED_VALUES * 4:
            held.add(target.lower())
            targets.append(target)
            observed[target.lower()] = (_as_exported(row), marks_of(row))
    return (
        targets,
        _collect_persistence_images(
            report.persistence, admitted, tuple(_written_data(report, admitted))
        ),
        {("selection_registry", key): held for key, held in observed.items()},
        values,
    )


def selection_specific(
    selections: dict[str, dict[str, Any]],
    asked: dict[tuple[str, str], str] | None = None,
    values_named: Collection[str] = (),
) -> tuple[dict[str, dict[str, Any]], list[tuple[str, str]]]:
    """A draft's selections narrowed to the values that stand alone, and each value left out.

    Each selection of a draft can match alone (its condition is the one
    selection, or ``1 of`` them), so each selected value is held to two tests,
    whatever recorded it, a sandbox included (:func:`_why_not_specific`). A
    value the platform's catalogue calls every Windows host's
    (``stated_host_values.benign_reason``), asked of the value as it is
    printed, is taken out; the reason given is true of the value as it was
    stated, which ``asked`` names (by selection and folded value);
    ``values_named`` are the folded registry paths known to name a value, which
    the catalogue is asked of as one. Last, a
    value some path or key Windows ships matches under the field's own
    operator (``stated_host_values.shipped_match``) is taken out: it fires on
    every host. A path matched by ``contains`` that names no folder is taken
    out (:data:`NO_FOLDER_REASON`). Then containment, read with case and separators folded
    (:func:`_contained`): a value matched by ``contains`` that another
    selected value lies under (a folder and a file in it, a key and its
    subkey) matches everything that value matches and more; a ``contains``
    value whose trailing components another ``contains`` value is
    (``\\Software\\Classes\\CLSID\\{x}`` beside ``\\CLSID\\{x}``) is the same
    object spelled longer, which the shorter matches in every spelling; and a
    value selected already is said twice. Each is taken out for the other. A
    selection left with no value is taken out. Second, each value taken out
    with why, in the order met: the catalogue's reason, the name's, the shipped path's, or one of
    :data:`CONTAINMENT_REASONS`. The builder and the sentence saying why no
    draft was built read this one decision.
    """
    left_out: list[tuple[str, str]] = []
    placed: list[tuple[str, str, str]] = []
    for name, selection in selections.items():
        for field_name, values in selection.items():
            for value in values if isinstance(values, list) else []:
                stated = str((asked or {}).get((name, value.lower()), value))
                why = _why_not_specific(
                    name, field_name, value, stated, value.lower() in values_named
                ) or _no_folder(name, field_name, value)
                if why:
                    left_out.append((value, why))
                else:
                    placed.append((name, field_name, value))
    kept: dict[str, dict[str, Any]] = {}
    for at, (name, field_name, value) in enumerate(placed):
        why = _contained(placed, at)
        if why:
            left_out.append((value, why))
            continue
        selection = kept.setdefault(
            name, {k: v for k, v in selections[name].items() if not isinstance(v, list)}
        )
        selection.setdefault(field_name, []).append(value)
    return kept, left_out


def _not_specific(selection: str, value: str) -> str:
    """Why the catalogue calls a value of ``selection`` every Windows host's, or ``""``."""
    from malspark.reporting.stated_host_values import benign_reason

    kind = _selection_kind(selection)
    return benign_reason(kind, value) if kind is not None else ""


def _why_not_specific(
    selection: str, field_name: str, value: str, stated: str, names_a_value: bool = False
) -> str:
    """Why a value printed in ``field_name`` of ``selection`` does not stand alone, or ``""``.

    First the catalogue, asked of the printed value; its reason is true of
    the value as it was stated (``stated``): the catalogue's own where the
    stated value is every host's, else, for a path printed as a name Windows
    ships alone, :data:`NAME_ALONE_REASON`. A registry path that names a value
    (``names_a_value``) is asked as one. Then the last check, asked of the
    value as it is printed and the way the rule matches it
    (``stated_host_values.shipped_match``): a value some path or key Windows
    ships matches under the field's operator fires on every host, and its
    reason says that (:data:`_SHIPPED_REASON`); where that key is a listed
    service's own key or a settings subkey under one, the catalogue's words
    for it.
    """
    from malspark.reporting.renderers.stix_renderer import catalogue_registry_reason
    from malspark.reporting.stated_host_values import (
        SERVICE_KEY_REASON,
        SERVICE_SUBKEY_REASON,
        SHIPPED_SERVICE_KEY_REASON,
        SHIPPED_SUBKEY_REASON,
        benign_reason,
        shipped_match,
    )

    kind = _selection_kind(selection)
    if kind is None:
        return ""
    why = benign_reason(kind, value)
    if not why and names_a_value:
        why = catalogue_registry_reason("registry_value", value)
    if why and kind.shape == "path":
        why = benign_reason(kind, stated) or NAME_ALONE_REASON
    if why:
        # The catalogue names the printed value itself: the same fact, said
        # in its own words.
        return why
    operator = field_name.partition("|")[2]
    matched = shipped_match(kind.shape, operator, value)
    if matched and kind.shape == "key" and benign_reason(kind, matched) == SERVICE_SUBKEY_REASON:
        # A service's settings subkey the value matches: the catalogue's words for it.
        return SHIPPED_SUBKEY_REASON[operator]
    if matched and kind.shape == "key" and benign_reason(kind, matched) == SERVICE_KEY_REASON:
        # A listed service's own key, which not every installation has: the
        # catalogue's words for it.
        return SHIPPED_SERVICE_KEY_REASON[operator]
    if matched:
        return _SHIPPED_REASON[kind.shape == "key"][operator]
    return ""


def _no_folder(selection: str, field_name: str, value: str) -> str:
    """:data:`NO_FOLDER_REASON` for a path matched by ``contains`` that names no folder, or
    ``""``."""
    kind = _selection_kind(selection)
    if (
        kind is not None
        and kind.shape != "key"
        and field_name.endswith("|contains")
        and not re.search(r"[\\/]", value)
    ):
        return NO_FOLDER_REASON
    return ""


# Why a path matched by ``contains`` is left out that names no folder: the
# name alone is found inside every longer name that ends with it.
NO_FOLDER_REASON = (
    "it names no folder, and a name alone matched anywhere is found inside longer names"
)


# Why a value is left out that a path Windows ships (a key every installation
# has) matches under the selection's operator, by whether it is a key and by
# the operator.
_SHIPPED_REASON = {
    False: {
        "endswith": "a path Windows ships on every host ends with it",
        "contains": "a path Windows ships on every host holds it",
        "": "it is a path Windows ships on every host",
    },
    True: {
        "endswith": "a registry key every Windows installation has ends with it",
        "contains": "a registry key every Windows installation has holds it",
        "": "it is a registry key every Windows installation has",
    },
}


# Why a path is taken out whose printed form is a name Windows ships alone,
# while the path as stated is not one of Windows' own.
NAME_ALONE_REASON = (
    "its name alone is a file Windows ships, and the folder it was stated in is written "
    "differently on each host"
)


# Why a value is taken out for another selected value of its draft.
CONTAINMENT_REASONS = (
    "a selected value lies under it, so it matches everything that value matches and more",
    "a selected value is its trailing part, which matches it in every spelling",
    "it is selected already",
)


def _folded(value: str) -> str:
    """A selected value as containment reads it: lower case, ``\\`` for ``/``, one leading
    ``\\`` and no trailing one, so a value holds another only as whole components."""
    return "\\" + value.lower().replace("/", "\\").strip("\\")


def _contained(placed: list[tuple[str, str, str]], at: int) -> str:
    """Why the value at ``at`` is taken out for another selected value, or ``""``."""
    folded = _folded(placed[at][2])
    contains = placed[at][1].endswith("|contains")
    for other, (_, field_name, value) in enumerate(placed):
        if other == at:
            continue
        text = _folded(value)
        if text == folded:
            if other < at:
                return CONTAINMENT_REASONS[2]
            continue
        if not contains:
            continue
        if folded + "\\" in text:
            return CONTAINMENT_REASONS[0]
        if field_name.endswith("|contains") and folded.endswith(text):
            return CONTAINMENT_REASONS[1]
    return ""


# How many values of each selection the first draft names as its sources.
_FIRST_DRAFT_SOURCES = 5
# The IOC-table kind each selection's values are read as, by the selection's name.
_SELECTION_KINDS = {
    "selection_registry": "registry",
    "selection_persistence": "path",
    "selection_payload": "path",
    **{selection: kind for kind, (_, selection, _) in _STATED_FIELDS.items()},
}


def _selection_kind(selection: str) -> Any:
    """The vocabulary kind a selection's values are read as, or ``None``: its first of that kind."""
    from malspark.reporting.stated_host_values import host_kinds

    table_kind = _SELECTION_KINDS.get(selection)
    return next((k for k in host_kinds().values() if k.table_kind == table_kind), None)


def _sigma_drafts(report: MalwareReport) -> tuple[list[_SigmaDraft], int, list[str]]:
    """Every Sigma draft the run's values give, each narrowed (:func:`selection_specific`).

    First the draft over registry keys, images and the paths persistence's
    data names (``registry_event``, else ``process_creation`` when no key is
    left), each value in a field its log source has for it
    (:meth:`_Registered.selections`), and a value no field of it holds left
    out with why; then one per log source of the stated
    values (:func:`_stated_drafts`); a draft left with no selection is not
    one; a draft built keeps each value left out of it, with why
    (``left_out``). Second, how many generic names were left out; third, why
    each value was left out, which is read only when no draft is built: every
    value left out then is one the catalogue's question took out, since
    containment always keeps the narrower value.
    """
    from malspark.reporting.stated_host_values import ends_not_marked

    events = RunEvents(report)
    asked_targets, registered, held, value_paths = _sigma_values(report)
    open_ended = {_as_exported(r) for r in _stated_rows(report) if ends_not_marked(r.published)}
    registry_open = {
        value
        for (name, value), (shown, _) in held.items()
        if name == "selection_registry" and shown in open_ended
    }
    registry_targets, keys_left_out, rests_on = _recorded_targets(
        report, events, asked_targets, registry_open
    )

    def _first(category: str) -> tuple[_SigmaDraft, list[tuple[str, str]]]:
        selections: dict[str, dict[str, Any]] = {}
        if registry_targets:
            selections["selection_registry"] = {"TargetObject|contains": registry_targets}
        persistence, named, unheld = registered.selections(category)
        selections.update(persistence)
        picked = {("selection_registry", p.lower()): f"registry:{p}" for p in registry_targets}
        for name, selection in persistence.items():
            for values in selection.values():
                picked.update({(name, p.lower()): f"persistence:{p}" for p in values})
        without_event = dict(rests_on)
        left_out = list(keys_left_out)
        for name, selection in list(persistence.items()):
            for field_name, values in selection.items():
                for value in list(values):
                    rests = _registered_standing(report, events, field_name, value)
                    if rests.left_out:
                        values.remove(value)
                        left_out.append((value, rests.left_out))
                    elif rests.basis != "event":
                        without_event[(name, value.lower())] = (value, rests.basis)
        logsource = {"product": "windows", "category": category}
        draft = _SigmaDraft(
            "",
            logsource,
            selections,
            [],
            picked=picked,
            held=held,
            stated=named,
            registry_values=value_paths,
            events_left_out=left_out,
            without_event=without_event,
        )
        return draft, unheld

    # A registry event while a key is left to select on, else a process
    # creation (:meth:`_Registered.selections`).
    first, unheld = _first("registry_event")
    if not registry_targets or "selection_registry" not in _narrowed(first)[0]:
        first, unheld = _first("process_creation")
    stated, generic = _stated_drafts(report, events)
    drafts: list[_SigmaDraft] = []
    reasons: list[str] = []
    files_left_out: list[tuple[str, str]] = []
    events_left_out: list[tuple[str, str]] = []
    for draft in [first, *stated] if first.selections or first.events_left_out else stated:
        selections, left_out = _narrowed(draft)
        if not draft.suffix:
            left_out = [*left_out, *unheld]
        without = [*left_out, *draft.files_left_out, *draft.events_left_out]
        reasons.extend(why for _, why in without)
        if not selections:
            files_left_out.extend(draft.files_left_out)
            events_left_out.extend(draft.events_left_out)
            continue
        kept = {
            (name, value.lower())
            for name, selection in selections.items()
            for values in selection.values()
            if isinstance(values, list)
            for value in values
        }
        logsource = draft.logsource
        # The first draft names its first five values of each selection.
        most = _MAX_STATED_VALUES if draft.suffix else _FIRST_DRAFT_SOURCES
        named: dict[str, int] = {}
        sources: list[str] = []
        for key, line in draft.picked.items():
            if key in kept and named.get(key[0], 0) < most:
                named[key[0]] = named.get(key[0], 0) + 1
                sources.append(line)
        drafts.append(
            _SigmaDraft(
                draft.suffix,
                logsource,
                selections,
                sources,
                _observed_values(held for key, held in draft.held.items() if key in kept),
                [
                    shown
                    for key, (shown, _) in draft.held.items()
                    if key in kept and shown in open_ended
                ],
                left_out=left_out,
                files_left_out=draft.files_left_out,
                registry_values=draft.registry_values,
                registry_open=registry_open,
                events_left_out=draft.events_left_out,
                without_event={k: v for k, v in draft.without_event.items() if k in kept},
                values=len(kept),
                a_run_is_recorded=events.ran,
            )
        )
    if drafts:
        drafts[0] = replace(
            drafts[0],
            files_left_out=drafts[0].files_left_out or files_left_out,
            events_left_out=[*drafts[0].events_left_out, *events_left_out],
        )
    return drafts, generic, reasons


def _recorded_targets(
    report: MalwareReport, events: RunEvents, targets: list[str], unended: Collection[str]
) -> tuple[list[str], list[tuple[str, str]], dict[tuple[str, str], tuple[str, Basis]]]:
    """The registry paths the record leaves in a rule, each left out with why, and what
    each kept without an event of a run rests on. ``unended`` are the folded ones a rule
    matches anywhere (:func:`_registry_as_logged`)."""
    if not targets:
        return [], [], {}
    behind: dict[str, tuple[list[str], str]] = {}
    recorded: set[str] = set()
    for row in _table_rows(report):
        if row.kind in _STATED_REGISTRY_KINDS:
            form = "\\" + _hiveless_key(row.value, value_suffix=False).lower()
            refs, source = behind.get(form, ([], ""))
            behind[form] = ([*refs, *row.evidence_ids], source or str(row.source or ""))
            if row.observed_in:
                recorded.add(form)
    kept: list[str] = []
    left_out: list[tuple[str, str]] = []
    without_event: dict[tuple[str, str], tuple[str, Basis]] = {}
    for target in targets:
        refs, source = behind.get(target.lower(), ([], "sandbox"))
        rests = events.standing(
            "registry",
            target,
            refs=refs,
            source=source,
            recorded=target.lower() in recorded,
            open_ended=target.lower() in unended,
        )
        if rests.left_out:
            left_out.append((target, rests.left_out))
            continue
        kept.append(target)
        if rests.basis != "event":
            without_event[("selection_registry", target.lower())] = (target, rests.basis)
    return kept, left_out, without_event


# What an event records of each field of the first draft persistence's data is selected in.
_REGISTERED_AS = {
    "Image|endswith": "image",
    "CommandLine|contains": "command",
    "Details|contains": "data",
}


def _registered_standing(
    report: MalwareReport, events: RunEvents, field_name: str, value: str
) -> Standing:
    """What the record makes of a program or a path persistence registers, as a field holds it."""
    wanted = value.replace("/", "\\").strip("\\").lower()
    refs: list[str] = []
    source = ""
    for mech in report.persistence:
        if wanted in f"{mech.payload}\n{mech.target}".replace("/", "\\").lower():
            refs.append(mech.evidence_ref)
            source = source or ("sandbox" if mech.pids else "persistence")
    return events.standing(
        _REGISTERED_AS[field_name],
        value,
        refs=[ref for ref in refs if ref],
        # What no mechanism names was read from the data of a value a sandbox recorded.
        source=source or "sandbox",
    )


def _narrowed(draft: _SigmaDraft) -> tuple[dict[str, dict[str, Any]], list[tuple[str, str]]]:
    """A draft's selections narrowed (:func:`selection_specific`), each value asked as it was
    named."""
    return selection_specific(
        draft.selections,
        {**{key: shown for key, (shown, _) in draft.held.items()}, **draft.stated},
        draft.registry_values,
    )


# The field each log source of the first draft records persistence's data
# in: a registry event writes the value's data, a process creation the
# command line it runs.
_PAYLOAD_FIELDS = {
    "registry_event": "Details|contains",
    "process_creation": "CommandLine|contains",
}


def _observed_values(held: Iterable[tuple[str, list[ObservedIn]]]) -> list[str]:
    """``<value>: observed in detonation 2, …`` for each value only further detonations observed.

    ``held`` is each selected value as shown, with the marks of every row
    that reduces to it: a value is a further detonation's only where every
    such row is (:func:`_later_only`), so one row the job's own detonation
    observed says nothing of it.
    """
    from malspark.reporting.detonation_marks import later_only_words
    from malspark.reporting.ledger_projection import stated_marks

    out: list[str] = []
    for shown, marks in held:
        later = later_only_words(stated_marks(marks))
        if later:
            out.append(f"{_one_line(shown)}: {later}")
    return out


# Why no Sigma draft was built when nothing is left to select on; the
# signatures' clause is added when a sandbox recorded any.
_SIGMA_NOTHING_TO_SELECT = (
    "no registry key, image path, file, folder, stream, scheduled task, service or named pipe "
    "that this run publishes or a sandbox watched is left to select on"
)
# The clause for the generic names the analysis states, which select nothing alone.
_SIGMA_GENERIC_LEFT_OUT = (
    "; {count} the analysis states {are} a name ordinary software also uses, which is never "
    "selected on alone"
)
# The clause for the values the catalogue's question took out
# (:func:`selection_specific`), with each reason once.
_SIGMA_EVERY_HOST_LEFT_OUT = (
    "; {count} a sandbox watched or the run publishes {are} never selected on: {reasons}"
)
# The clause for the values under a key every host has whose writer no record places.
_SIGMA_UNPLACED_LEFT_OUT = (
    "; {count} a sandbox recorded under a key every Windows installation has {are} left out, "
    "since no record read places {their} writer in the sample's process tree"
)
_SIGMA_SIGNATURES_SELECT_NOTHING = (
    "; the {count} the sandbox recorded {are} its reading of what it saw, a field of no log, "
    "so a rule selecting on {them} would match no event"
)
_DRAFT_RAISED = "its draft failed while it was built; the worker log names the error"
# How a format is named in the sentence that says it has no draft.
_DRAFT_LABEL = {"yara": "YARA", "sigma": "Sigma", "suricata": "Suricata", "snort": "Snort"}


def drafts_not_built(report: MalwareReport, rules: list[DetectionRule]) -> list[DraftNotBuilt]:
    """The formats the drafts left out for want of a value to match on, each with why.

    The report says so where it lists the drafts instead of leaving the format
    out unsaid. A Benign verdict, which drafts nothing and says so on its own,
    adds nothing here.
    """
    if is_benign(report):
        return []
    return [*_sigma_not_built(report, rules), *_suricata_not_built(report, rules)]


def _suricata_not_built(report: MalwareReport, rules: list[DetectionRule]) -> list[DraftNotBuilt]:
    """Why no published network value left a rule to draft (:func:`_suricata_draft`).

    A run that publishes no network value has no Suricata draft and adds nothing.
    """
    if any(rule.kind == "suricata" for rule in rules):
        return []
    try:
        draft, why = _suricata_draft(report)
    except Exception:  # noqa: BLE001 - the builder raised the same and logged it
        return [DraftNotBuilt(kind="suricata", why=_DRAFT_RAISED)]
    if draft is not None:
        return [DraftNotBuilt(kind="suricata", why=_DRAFT_RAISED)]
    return [DraftNotBuilt(kind="suricata", why=why)] if why else []


def _sigma_not_built(report: MalwareReport, rules: list[DetectionRule]) -> list[DraftNotBuilt]:
    """Why the run has no Sigma rule.

    A Sigma draft selects only on a value a log records (:func:`_build_sigma`);
    when none is left there is none. A draft the gate refused
    (:func:`_sigma_gate_reason`) adds nothing here.
    """
    if _sigma_gate_reason(report):
        return []
    if any(rule.kind == "sigma" for rule in rules):
        return []
    drafts, generic, every_host = _sigma_drafts(report)
    if drafts:
        return [DraftNotBuilt(kind="sigma", why=_DRAFT_RAISED)]
    why = _SIGMA_NOTHING_TO_SELECT
    if generic:
        why += _SIGMA_GENERIC_LEFT_OUT.format(
            count="the value" if generic == 1 else f"the {generic} values",
            are="is" if generic == 1 else "are each",
        )
    if every_host:
        why += _SIGMA_EVERY_HOST_LEFT_OUT.format(
            count="the value" if len(every_host) == 1 else f"the {len(every_host)} values",
            are="is" if len(every_host) == 1 else "are",
            reasons=" and ".join(dict.fromkeys(every_host)),
        )
    unplaced = _unplaced_autostarts(report)
    if unplaced:
        why += _SIGMA_UNPLACED_LEFT_OUT.format(
            count="the value" if unplaced == 1 else f"the {unplaced} values",
            are="is" if unplaced == 1 else "are",
            their="its" if unplaced == 1 else "their",
        )
    # The rows the report's signature table prints, not the texts a draft's
    # description lists (two signatures may share one description).
    count = len(printed_signatures(report.dynamic.sandbox_signatures)) if report.dynamic else 0
    if count:
        why += _SIGMA_SIGNATURES_SELECT_NOTHING.format(
            count="signature" if count == 1 else f"{count} signatures",
            are="is" if count == 1 else "are",
            them="it" if count == 1 else "them",
        )
    return [DraftNotBuilt(kind="sigma", why=why)]


def not_drafted_sentence(item: DraftNotBuilt) -> str:
    """The sentence a report prints for a format with no draft."""
    label = _DRAFT_LABEL.get(item.kind, item.kind)
    return f"No {label} draft: {item.why}."


def _signatures_named(signatures: list[str]) -> str:
    """The clause a Sigma draft's description names the sandbox's signatures in, or ``""``."""
    if not signatures:
        return ""
    return (
        ". The sandbox recorded these signatures, which name no log field and are not "
        "selected on: " + "; ".join(signatures)
    )


def _open_ended_named(values: list[str]) -> str:
    """The clause a Sigma draft's description names its values of no certain end in, or ``""``."""
    if not values:
        return ""
    return (
        ". Selected values found only inside a longer run of text, which does not mark where "
        "they end: " + "; ".join(_one_line(value) for value in values)
    )


def _observed_named(observed: list[str]) -> str:
    """The clause a Sigma draft's description names its later-detonation values in, or ``""``."""
    if not observed:
        return ""
    return ". Selected values cited from a later detonation and not from the first: " + "; ".join(
        observed
    )


def _files_named(left_out: list[tuple[str, str]]) -> str:
    """The description's last sentence: the files not selected on, counted by why, or ``""``."""
    if not left_out:
        return ""
    return ". " + FILES_LEFT_OUT.format(counted=counted_reasons(why for _, why in left_out))


def _events_named(left_out: list[tuple[str, str]]) -> str:
    """The clause that counts by why every other value the record gives a reason against."""
    if not left_out:
        return ""
    return ". " + EVENTS_LEFT_OUT.format(counted=counted_reasons(why for _, why in left_out))


def _without_event_named(kept: list[tuple[str, Basis]], a_run_is_recorded: bool) -> str:
    """The clause a Sigma draft names its values no event was read of in, or ``""``."""
    if not kept:
        return ""
    out = ""
    if not a_run_is_recorded:
        out = f". {NO_RUN[0].upper()}{NO_RUN[1:]}, so none of a selected value"
    for basis, words in WITHOUT_EVENT.items():
        named = [_one_line(value) for value, rests in kept if rests == basis]
        if named and (a_run_is_recorded or basis != "text"):
            out += f". Selected values {words}: " + "; ".join(named)
    return out


def _collect_signature_names(report: MalwareReport) -> list[str]:
    """Each sandbox signature's description, else its name, whole, most severe first."""
    if report.dynamic is None:
        return []
    out: list[str] = []
    seen: set[str] = set()
    sigs: list[SandboxSignature] = sorted(
        report.dynamic.sandbox_signatures,
        key=lambda s: -1 if s.severity is None else s.severity,
        reverse=True,
    )
    for sig in sigs:
        text = (sig.description or sig.name).strip()
        if not text or text.lower() in seen:
            continue
        seen.add(text.lower())
        out.append(text)
    return out


def _selected_values(selections: dict[str, dict[str, Any]]) -> list[str]:
    """Every value a draft's selections select on, in order."""
    return [
        value
        for selection in selections.values()
        for values in selection.values()
        if isinstance(values, list)
        for value in values
    ]


def _sigma_tags(report: MalwareReport, selected: list[str]) -> list[str]:
    """The ATT&CK tags of a draft: the techniques that name a value it selects, and their tactics.

    A technique is tagged only where its own statement, its evidence quotes
    and roots, names a value the draft selects, whole and delimited at both
    ends in any spelling a run's text writes it in
    (``stated_host_values.delimited_in``); a stream's name also after the
    colon that ends its file's name. A tactic is tagged only for a technique
    kept, from a cell the report published, its words joined by hyphens as
    Sigma 2 writes them (``attack.command-and-control``). A draft no technique
    names has no tag.
    """
    from malspark.reporting.stated_host_values import delimited_in, encodings

    names = list(
        dict.fromkeys(
            (form, value.startswith(":"))
            for value in selected
            if (bare := value.strip().lower().strip("\\").lstrip(":"))
            for form in encodings(bare)
        )
    )

    def _names(text: str) -> bool:
        # A code mark is read as the quote it is.
        lowered = text.lower().replace("`", "'")
        return any(
            delimited_in(form, lowered)
            or (stream and delimited_in(form, lowered, after_colon=True))
            for form, stream in names
        )

    tags: list[str] = []
    seen: set[str] = set()
    kept: set[str] = set()
    for mapping in report.ttp_mappings:
        tid = mapping.technique_id
        if not tid or not any(
            _names(text) for text in [*mapping.evidence_quotes, *mapping.evidence_roots]
        ):
            continue
        kept.add(tid.lower())
        tag = f"attack.{tid.lower()}"
        if tag not in seen:
            seen.add(tag)
            tags.append(tag)
    for cell in report.capability_matrix:
        # A cell the report did not publish (an id the catalogue lacks, or one
        # the sample cannot host) is no tactic a deployed rule should claim.
        if cell.not_published or cell.technique_id.lower() not in kept:
            continue
        name = cell.tactic_name.lower().replace("&", "and").replace(" ", "-")
        tag = f"attack.{name}" if name else ""
        if tag and tag not in seen:
            seen.add(tag)
            tags.append(tag)
    return tags


def _validate_sigma(body: str) -> str | None:
    try:
        parsed = yaml.safe_load(body)
    except Exception as exc:  # noqa: BLE001
        return f"yaml.safe_load failed: {exc}"
    if not isinstance(parsed, dict):
        return "sigma body did not parse to a mapping"
    required = {"title", "id", "detection", "logsource"}
    missing = required - parsed.keys()
    if missing:
        return f"sigma rule missing keys: {', '.join(sorted(missing))}"
    return None


# ---------------------------------------------------------------------------
# Suricata
# ---------------------------------------------------------------------------


# The range of rule ids reserved for local use, which no published ruleset
# numbers its rules in (https://sidallocation.org, which Suricata's manual
# refers to for the ranges).
_LOCAL_SIDS = range(1_000_000, 2_000_000)
# The most rules one draft holds: one a domain, URL and user agent, and one
# over all the addresses.
_MOST_SURICATA_SIDS = 3 * _MAX_SURICATA_RULES + 1
_SURICATA_MAX_BODY_BYTES = 16_000
_SID_RE = re.compile(r"^alert .*\bsid:(\d+);")


def _build_suricata(report: MalwareReport) -> DetectionRule | None:
    """The Suricata draft of this run, or ``None`` where it would hold no rule."""
    return _suricata_draft(report)[0]


def _suricata_draft(report: MalwareReport) -> tuple[DetectionRule | None, str]:
    """Alert rules over the network indicators this run publishes, and no others.

    Without one ``alert`` line there is no draft, and the second answer is why
    (:func:`_suricata_nothing_left`); it is ``""`` beside a draft and for a run
    that publishes no network value.

    A published user agent is one of them: the header every HTTP request the
    sample's session makes carries, matched in the sensor's ``http.user_agent``
    buffer. Its rules follow the others, so a run that publishes none keeps the
    SIDs it had.
    """
    from malspark.reporting.defang import defang

    published = [
        row
        for row in _matchable_rows(report)
        if row.kind in _DRAFT_NETWORK_KINDS or row.kind == _USER_AGENT_KIND
    ]
    events = RunEvents(report)
    published, rests, left_out = _recorded_traffic(events, published)
    why = {(row.kind, row.value): _why_published(row) for row in published}
    domains = [NetworkDomain(fqdn=row.value) for row in published if row.kind == "domain"]
    ips = [NetworkIP(address=row.value) for row in published if row.kind == "ip"]
    urls = []
    # A request to a name of an anonymity network reaches no sensor in the clear:
    # what one can see is the look-up of the name. One the sandbox recorded in the
    # clear went another way, where a sensor reads it.
    names = {domain.fqdn.strip(". ").lower() for domain in domains}
    in_the_clear: set[str] = set()
    for row in published:
        if row.kind != "url":
            continue
        host = _anonymity_host(row.value)
        if not host or events.request_in_the_clear(row.value):
            urls.append(NetworkURL(url=row.value))
            in_the_clear.add(host)
        elif host not in names:
            names.add(host)
            domains.append(NetworkDomain(fqdn=host))
            why[("domain", host)] = _why_published(row)
            rests[("domain", host)] = rests[("url", row.value)]
    # A sensor's ``http.user_agent`` buffer holds the header trimmed, so a
    # user agent is drafted, deduplicated and explained by its trimmed text.
    agent_why: dict[str, str] = {}
    for row in published:
        if row.kind == _USER_AGENT_KIND and _draftable_agent(str(row.value or "")):
            trimmed = str(row.value).strip()
            if trimmed not in agent_why:
                agent_why[trimmed] = why[(row.kind, trimmed)] = _why_published(row)
                rests[(row.kind, trimmed)] = rests[(row.kind, row.value)]
    agents = list(agent_why)

    if not (domains or ips or urls or agents):
        return None, _suricata_nothing_left([], 0, 0, cut=False, left_out=left_out)

    seed = _rule_name_seed(report)
    # "unattributed" rather than "unknown": the comment is read by whoever
    # deploys the rule, and "family: unknown" reads like a failed lookup rather
    # than a report that never claimed a family.
    family = "unattributed" if seed.strip().lower() in _PLACEHOLDER_NAMES else seed
    sha256 = report.identity.hashes.sha256
    rule_name = f"Malspark_AutoGen_Suricata_{_rule_name_component(report)}"

    sources: list[str] = []
    lines: list[str] = [
        f"# Auto-generated by Malspark for sha256 {sha256}",
        _comment(
            f"Family: {family}; verdict: {report.verdict_as_published()}; "
            f"generated_at: {report.generated_at.isoformat()}"
        ),
        "# Review and renumber SIDs before deploying to production.",
    ]
    header = len(lines)
    # What each rule written matches rests on, one entry a value.
    drafted: list[Basis] = []
    # The comment on a value no event was read of, and the SIDs of the rules it stands above.
    marked: dict[str, list[int]] = {}

    def _says(kind: str, value: str) -> list[str]:
        """The comments above a rule for a value: why it is published, and that no event of it
        was read, where none was."""
        basis = rests[(kind, value)]
        drafted.append(basis)
        said = [_comment(why.get((kind, value), value))]
        if basis != "event" and (events.ran or basis != "text"):
            words = WITHOUT_EVENT[basis]
            said.append(_comment(f"{words[0].upper()}{words[1:]}."))
            marked.setdefault(said[-1], []).append(sid)
        return said

    sid = _first_sid(sha256)

    for domain in domains[:_MAX_SURICATA_RULES]:
        rule = _suricata_dns_rule(domain, sid, sha256, family)
        if rule is not None:
            lines.extend(_says("domain", domain.fqdn))
            name = domain.fqdn.strip(". ").lower()
            if name.endswith(_ANONYMITY_ENDINGS) and name not in in_the_clear:
                lines.append(_comment(_LOOK_UP_RULE))
            lines.append(rule)
            sources.append(f"domain:{domain.fqdn}")
            sid += 1

    if ips:
        # An address the sandbox only extracted is no server the sample was seen to reach.
        what = (
            "address"
            if any(r.kind == "ip" and r.source == "extracted" for r in published)
            else "C2 IP"
        )
        rule = _suricata_ip_rule(ips[:_MAX_SURICATA_RULES], sid, sha256, family, what)
        if rule is not None:
            for ip in ips[:_MAX_SURICATA_RULES]:
                lines.extend(_says("ip", ip.address))
            lines.append(rule)
            sources.append("ips:" + ",".join(ip.address for ip in ips[:_MAX_SURICATA_RULES]))
            sid += 1

    refusals: list[str] = []
    without_rule: list[str] = []
    for url in urls[:_MAX_SURICATA_RULES]:
        refused = _whole_host_refusal(url.url)
        if refused:
            without_rule.append(_comment(f"{_NO_RULE}{defang(str(url.url), 'url')}: {refused}"))
            refusals.append(refused)
            continue
        rule = _suricata_http_rule(url, sid, sha256, family)
        if rule is not None:
            lines.extend(_says("url", url.url))
            if rule.startswith("alert tls"):
                named = rule.startswith("alert tls any any -> any any ")
                lines.append(_comment(_WHOLE_HOST_RULE if named else _WHOLE_ADDRESS_RULE))
            lines.append(rule)
            sources.append(f"url:{url.url}")
            sid += 1

    for agent in agents[:_MAX_SURICATA_RULES]:
        rule = _suricata_user_agent_rule(agent, sid, sha256, family)
        if rule is not None:
            lines.extend(_says(_USER_AGENT_KIND, agent))
            lines.append(rule)
            sources.append(f"{_USER_AGENT_KIND}:{agent}")
            sid += 1

    if drafted and not events.ran:
        lines.insert(header, f"# {NO_RUN[0].upper()}{NO_RUN[1:]}.")
        header += 1
    # After every rule: a comment never takes the room of a rule.
    lines.extend(without_rule)
    if left_out:
        lines.append("# " + EVENTS_LEFT_OUT.format(counted=counted_reasons(left_out)))
    counted: tuple[tuple[str, list[Any]], ...] = (
        ("domains", domains),
        ("addresses", ips),
        ("URLs", urls),
        ("user agents", agents),
    )
    for what, rows in counted:
        if len(rows) > _MAX_SURICATA_RULES:
            lines.append(
                "# " + LEFT_OUT_COMMENT.format(rest=len(rows) - _MAX_SURICATA_RULES, what=what)
            )

    capped = sum(max(0, len(rows) - _MAX_SURICATA_RULES) for _what, rows in counted)
    body = _suricata_body_within(lines, header=header, capped=capped)
    if marked and len("\n".join(lines).encode("utf-8")) > _SURICATA_MAX_BODY_BYTES:
        # A mark never takes the room of a rule: each is said once, above every rule.
        lines = [line for line in lines if line not in marked]
        rows_kept = _suricata_body_within(lines, header=header, capped=capped).split("\n")
        rows_kept[header:header] = _marks_said_once(marked, rows_kept)
        body = "\n".join(rows_kept)
    if not any(line.startswith("alert") for line in body.splitlines()):
        tried = sum(min(len(rows), _MAX_SURICATA_RULES) for _what, rows in counted)
        why_none = _suricata_nothing_left(
            refusals,
            tried - len(refusals),
            capped,
            cut=any(x.startswith("alert") for x in lines),
            left_out=left_out,
        )
        return None, why_none

    compile_error = _validate_suricata(body)
    draft = DetectionRule(
        kind="suricata",
        name=rule_name,
        body=body,
        source_evidence=sources,
        compile_error=compile_error,
        no_event_read=without_event_words(
            [basis for basis in drafted if basis != "event"], len(drafted), events.ran
        ),
    )
    return draft, ""


def _first_sid(sha256: str) -> int:
    """The id of a draft's first rule; each further rule takes the next one.

    Read from the sample's digest alone, so a sample's draft keeps its ids on
    every render, and spread over every place of the local range from which
    the largest draft still ends inside it. Two samples' ids meet only where
    their first ids are closer than a draft is long.
    """
    places = len(_LOCAL_SIDS) - _MOST_SURICATA_SIDS + 1
    place = int(hashlib.sha256(sha256.lower().encode()).hexdigest(), 16) % places
    return _LOCAL_SIDS[place]


# What a rule matches of a published value, as the record of a run's traffic is asked of it.
_TRAFFIC_ASKED = {"domain": "domain", "ip": "ip", _USER_AGENT_KIND: "user_agent"}


def _recorded_traffic(
    events: RunEvents, published: list[Any]
) -> tuple[list[Any], dict[tuple[str, str], Basis], list[str]]:
    """The published rows the record leaves in a rule, what each rests on, and why each
    other is left out."""
    kept: list[Any] = []
    rests: dict[tuple[str, str], Basis] = {}
    left_out: list[str] = []
    for row in published:
        kind, element = _TRAFFIC_ASKED.get(row.kind, "url"), str(row.value or "")
        if kind == "url":
            try:
                parts = urlsplit(element.strip())
                host = (parts.hostname or "").lower()
            except ValueError:
                host = ""
            if host and _anonymity_host(element) and not events.request_in_the_clear(element):
                kind, element = "domain", host
            elif host and parts.scheme.lower() in _TLS_SCHEMES:
                kind, element = "host", host
        standing = events.standing(
            kind,
            element,
            refs=row.evidence_ids,
            source=str(row.source or ""),
            recorded=bool(row.observed_in),
        )
        if standing.left_out:
            left_out.append(standing.left_out)
            continue
        kept.append(row)
        rests[(row.kind, row.value)] = standing.basis
    return kept, rests, left_out


# The endings of the names an anonymity network resolves itself: a request to one
# travels inside the network's own encrypted connections.
_ANONYMITY_ENDINGS = (".onion", ".i2p")
# What stands above a look-up rule on such a name.
_LOOK_UP_RULE = (
    "The rule matches a look-up of the name: a request to it travels encrypted inside its "
    "anonymity network, where no sensor reads the host or the path."
)


def _anonymity_host(url: str) -> str:
    """The host of ``url`` where only an anonymity network resolves it, else ``""``."""
    try:
        host = (urlsplit(str(url or "").strip()).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    return host if host.endswith(_ANONYMITY_ENDINGS) else ""


def _suricata_nothing_left(
    refusals: list[str],
    unmatched: int,
    capped: int,
    *,
    cut: bool,
    left_out: Sequence[str] = (),
) -> str:
    """Why a run that publishes network values has no Suricata rule, as a clause.

    ``refusals`` is the reason of each URL refused (:func:`_whole_host_refusal`),
    ``unmatched`` how many values no rule could be written for, ``capped`` how
    many the per-kind cap left untried; ``cut`` that a rule was written and
    passed the draft's size; ``left_out`` why the record of a run leaves each
    other out (``recorded_events``). Counts and reasons only: the IOC table has
    the values. ``""`` where the run publishes none.
    """
    if not (refusals or unmatched or capped or cut or left_out):
        return ""
    if cut:
        return "its first rule does not fit the draft's size, and a rule is never cut short"
    why = "no published network value is left to match on"
    for reason, count in Counter(refusals).items():
        whose = "a published URL" if count == 1 else f"each of {count} published URLs"
        why += f"; for {whose}, {reason}"
    for reason, count in Counter(left_out).items():
        what = "a published value" if count == 1 else f"each of {count} published values"
        why += f"; for {what}, it is {reason}"
    if unmatched:
        what = "a published value" if unmatched == 1 else f"each of {unmatched} published values"
        why += f"; for {what}, this draft has no rule form for it"
    if capped:
        why += f"; {capped} more {'was' if capped == 1 else 'were'} not tried, past the draft's cap"
    return why


def _marks_said_once(marked: Mapping[str, list[int]], lines: list[str]) -> list[str]:
    """A comment for each mark of ``marked``, with the SIDs of the rules in ``lines`` it is on."""
    written = {int(sid) for line in lines for sid in _SID_RE.findall(line)}
    said: list[str] = []
    for mark, sids in marked.items():
        spans: list[list[int]] = []
        for sid in sorted(written.intersection(sids)):
            if spans and spans[-1][1] == sid - 1:
                spans[-1][1] = sid
            else:
                spans.append([sid, sid])
        if spans:
            which = ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in spans)
            said.append(f"{mark.rstrip('.')}, for a value of each of these rules: SID {which}.")
    return said


def _suricata_body_within(lines: list[str], header: int = 0, capped: int = 0) -> str:
    """The draft's lines, cut at a rule's end when they pass the draft's size.

    A rule is one line, so the cut falls between lines: a rule is kept whole
    or left out whole, with the comment written above it, and the closing
    note counts the rules left out, those cut here and the ``capped`` ones the
    per-kind cap left out before. The first ``header`` lines are the draft's own
    and are never taken for a rule's comment. Cutting the text itself left half a rule
    that a sensor would refuse or, worse, read differently.
    """
    body = "\n".join(lines)
    if len(body.encode("utf-8")) <= _SURICATA_MAX_BODY_BYTES:
        return body
    kept: list[str] = []
    used = 0
    for line in lines:
        used += len(line.encode("utf-8")) + 1
        if used > _SURICATA_MAX_BODY_BYTES:
            break
        kept.append(line)
    # The comments above the first rule left out belong to it; one that stands
    # for a value without a rule is whole by itself.
    while len(kept) > header and kept[-1].startswith("#"):
        if kept[-1].startswith(f"# {_NO_RULE}"):
            break
        kept.pop()
    left_out = capped + sum(
        1 for line in lines[len(kept) :] if line.startswith(("alert", f"# {_NO_RULE}"))
    )
    kept.append(
        f"# (cut at the draft's size: {left_out:,} more indicators are not included; "
        "the report's IOC table carries every indicator)"
    )
    return "\n".join(kept)


_SURICATA_CONTENT_RE = re.compile(r"[^A-Za-z0-9._:/\-?=& ]")


def _suricata_content_escape(value: str) -> str:
    """Escape content values to Suricata's hex-byte syntax for unsafe chars.

    Suricata's ``content:`` directive accepts ASCII plus ``|XX|`` hex bytes.
    We pass through a conservative safe set and hex-encode the rest, so the
    resulting rule cannot break out of the string and inject a directive.
    A sensor compares bytes, so a character outside the safe set is written
    as the bytes of its UTF-8 encoding, one ``|XX|`` pair each: its code
    point written as hex matched nothing (``é`` is ``|C3||A9|`` on the wire,
    not ``|E9|``) and, above U+00FF, was not a byte at all.
    """
    out: list[str] = []
    for ch in value:
        if _SURICATA_CONTENT_RE.match(ch):
            out.extend(f"|{byte:02X}|" for byte in ch.encode("utf-8", errors="surrogatepass"))
        else:
            out.append(ch)
    return "".join(out)


def _suricata_dns_rule(domain: NetworkDomain, sid: int, sha256: str, family: str) -> str | None:
    """One rule matching lookups of the published name and of names under it, and of no other.

    The buffer is read with a dot before it (``dotprefix``) and the content
    starts with one and is anchored at the end: a name that only holds the
    published one's letters (``notevil.example``, ``evil.example.net``) is another name.
    """
    fqdn = domain.fqdn.strip().strip(".")
    if not fqdn:
        return None
    content = _suricata_content_escape(f".{fqdn}")
    msg = f"Malspark AutoGen DNS: {fqdn} ({family})"
    return (
        f'alert dns any any -> any any (msg:"{_suricata_msg_escape(msg)}"; '
        f'dns.query; dotprefix; content:"{content}"; endswith; nocase; '
        f"classtype:trojan-activity; sid:{sid}; rev:1; "
        f"metadata:auto_generated malspark, sha256 {sha256[:12]};)"
    )


def _suricata_ip_rule(
    ips: list[NetworkIP], sid: int, sha256: str, family: str, what: str = "C2 IP"
) -> str | None:
    valid: list[str] = []
    for ip in ips:
        addr = ip.address.strip()
        if not addr:
            continue
        # Conservative: only IPv4/IPv6 chars and colons/dots.
        if not re.match(r"^[0-9a-fA-F:.]+$", addr):
            continue
        valid.append(addr)
    if not valid:
        return None
    ip_list = "[" + ",".join(valid) + "]"
    msg = f"Malspark AutoGen {what} ({family})"
    return (
        f'alert ip any any -> {ip_list} any (msg:"{_suricata_msg_escape(msg)}"; '
        f"classtype:trojan-activity; sid:{sid}; rev:1; "
        f"metadata:auto_generated malspark, sha256 {sha256[:12]};)"
    )


# What stands above a rule on the host of an encrypted request.
_WHOLE_HOST_RULE = (
    "The rule matches every connection to this host: the path is encrypted and not compared."
)
# What stands above one whose URL names an address: the handshake states no name.
_WHOLE_ADDRESS_RULE = (
    "The rule matches every TLS connection to this address and port: "
    "the path is encrypted and not compared."
)
# How a comment for a published URL without a rule begins.
_NO_RULE = "No rule for "


def _whole_host_refusal(url: str) -> str:
    """Why no rule is drafted on the host of a published URL, or ``""``.

    A rule on an encrypted request, or on a request whose URL names no path,
    matches everything sent to the host, and a well-known benign host is one
    ordinary machines contact: the URL is the indicator there, not its host.
    """
    from malspark.extractors.network_extractor import is_well_known_benign_host

    try:
        parts = urlsplit(str(url or "").strip())
        host = parts.hostname or ""
    except ValueError:
        return ""
    scheme = parts.scheme.lower()
    if scheme in _TLS_SCHEMES:
        compared = "address and port" if _address_in(host) else "host"
        why = f"its request is encrypted, so a rule could compare the {compared} alone"
    elif scheme in _HTTP_SCHEMES and parts.path in ("", "/") and not parts.query:
        why = "it names no path, so a rule could compare the host alone"
    else:
        return ""
    if not host or not is_well_known_benign_host(host):
        return ""
    return f"{why}, which is a well-known benign host"


def _address_in(host: str) -> str:
    """The address a URL's host is, in its one form, or ``""`` for a name."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return ""


def _suricata_http_rule(url: NetworkURL, sid: int, sha256: str, family: str) -> str | None:
    """One rule matching requests to a published URL, in the buffers a sensor fills.

    The host is the URL's alone, without its port and its user part, matched
    whole, and the fragment is left out: ``http.host`` holds no port and no
    request sends a fragment. An ``https`` request is encrypted: its host is
    the name the handshake states (``tls.sni``), and one on an address states
    none, so the rule names the address itself. A path written with ``%XX``
    is compared with the request's own spelling, since ``http.uri`` holds the
    decoded one. Any other scheme is not HTTP, and no HTTP rule matches it:
    none is drafted.
    """
    try:
        parts = urlsplit(str(url.url or "").strip())
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in _TLS_SCHEMES | _HTTP_SCHEMES or not host:
        return None
    address = _address_in(host)
    tail = (
        f"classtype:trojan-activity; sid:{sid}; rev:1; "
        f"metadata:auto_generated malspark, sha256 {sha256[:12]};)"
    )
    if parts.scheme.lower() in _TLS_SCHEMES:
        msg = _suricata_msg_escape(f"Malspark AutoGen TLS host: {host} ({family})")
        if address:
            return (
                f'alert tls any any -> [{address}] {port or 443} (msg:"{msg}"; '
                f"flow:established,to_server; {tail}"
            )
        return (
            f'alert tls any any -> any any (msg:"{msg}"; '
            f"flow:established,to_server; "
            f'tls.sni; content:"{_suricata_content_escape(host)}"; startswith; endswith; nocase; '
            f"{tail}"
        )
    # The buffer holds an IPv6 host in its brackets, and any host in lower case.
    host_content = _suricata_content_escape(f"[{host}]" if ":" in host else host)
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    path_content = _suricata_content_escape(target)
    path_buffer = "http.uri.raw" if _PERCENT_ENCODED_RE.search(target) else "http.uri"
    msg = f"Malspark AutoGen HTTP host: {host} ({family})"
    return (
        f'alert http any any -> any any (msg:"{_suricata_msg_escape(msg)}"; '
        f"flow:established,to_server; "
        f'http.host; content:"{host_content}"; startswith; endswith; '
        f'{path_buffer}; content:"{path_content}"; nocase; '
        f"{tail}"
    )


# The URL schemes whose requests a sensor sees encrypted.
_TLS_SCHEMES = frozenset({"https", "wss"})
# The ones whose requests it reads.
_HTTP_SCHEMES = frozenset({"http", "ws"})
_PERCENT_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")


# The fewest bytes, spaces aside, a user agent holds before a draft matches
# on it. A one-word product name (``Mozilla``, ``WinHTTP``) or a stray letter
# says too little to be a sample's own header even matched whole, and the
# shortest of the user agents a client library sends with its version
# (``curl/7.1``, ``Wget/1.2``) is eight bytes.
_MIN_USER_AGENT_BYTES = 8


def _draftable_agent(agent: str) -> bool:
    """Whether ``agent`` holds enough to draft a rule on (:data:`_MIN_USER_AGENT_BYTES`)."""
    return len(agent.strip().encode("utf-8", errors="surrogatepass")) >= _MIN_USER_AGENT_BYTES


def _suricata_user_agent_rule(agent: str, sid: int, sha256: str, family: str) -> str | None:
    """One rule matching ``agent`` as the whole of the request's ``User-Agent`` header.

    The value is the published text as the code sends it, every character the
    content syntax could read as its own (a quote, ``;``, a parenthesis, a
    control character) written as a hex byte, so the header's own
    ``(compatible; ...)`` cannot end the content or the rule. The content is
    anchored at both ends of the buffer (``startswith; endswith;``), as the
    STIX pattern compares the header whole: unanchored, a published
    ``Mozilla/5.0`` matched every browser's request. A value too short to
    draft on (:func:`_draftable_agent`) gets none. The content is the value
    trimmed, as the sensor's buffer holds the header: anchored with a space at
    an edge, it matched no request. The message names the family only: the
    comment above the rule carries the value.
    """
    if not _draftable_agent(agent):
        return None
    content = _suricata_content_escape(agent.strip())
    msg = f"Malspark AutoGen HTTP user agent ({family})"
    return (
        f'alert http any any -> any any (msg:"{_suricata_msg_escape(msg)}"; '
        f"flow:established,to_server; "
        f'http.user_agent; content:"{content}"; startswith; endswith; '
        f"classtype:trojan-activity; sid:{sid}; rev:1; "
        f"metadata:auto_generated malspark, sha256 {sha256[:12]};)"
    )


def _suricata_msg_escape(value: str) -> str:
    """``value`` as message text: no quote, ``;`` or backslash a sensor reads as syntax."""
    return _one_line(value).replace('"', "'").replace(";", ",").replace("\\", "/")


def _one_line(value: str) -> str:
    """``value`` on one line: each line break, as any line reader splits on, a space."""
    return " ".join(str(value).splitlines())


def _comment(text: str) -> str:
    """One comment line of a draft: text the sample can write (a family, a value) stays on it.

    A line break in a family name ended the comment and wrote what followed
    as a rule of its own, a ``pass`` rule included.
    """
    return f"# {_one_line(text)}"


_SURICATA_HEAD_RE = re.compile(r"^alert\s+\S+\s+")
_SURICATA_SID_RE = re.compile(r"\bsid:\s*\d+\b")
_SURICATA_MSG_RE = re.compile(r'\bmsg:"[^"]*"')
_SURICATA_END_RE = re.compile(r";\s*\)$")
_SURICATA_CONTENT_VALUE_RE = re.compile(r'\bcontent:"([^"]*)"')
_SURICATA_HEX_GROUP_RE = re.compile(r"\s*[0-9A-Fa-f]{2}(?:\s+[0-9A-Fa-f]{2})*\s*")


def _content_is_well_formed(line: str) -> bool:
    """Whether every ``|...|`` group of each content in ``line`` is hex byte pairs.

    A group of another shape (an odd digit, a code point of four, a ``|``
    left open) is a rule a sensor refuses.
    """
    for value in _SURICATA_CONTENT_VALUE_RE.findall(line):
        parts = value.split("|")
        if len(parts) % 2 == 0:
            return False
        if not all(_SURICATA_HEX_GROUP_RE.fullmatch(group) for group in parts[1::2]):
            return False
    return True


def _validate_suricata(body: str) -> str | None:
    """Per-line sanity check (no compiler available).

    A real Suricata binary would validate via ``suricata -T``; the per-rule
    checks here only flag rules that are obviously wrong. Order of options
    inside parentheses does not matter — only their presence.
    """
    bad: list[str] = []
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not (
            _SURICATA_HEAD_RE.match(line)
            and _SURICATA_SID_RE.search(line)
            and _SURICATA_MSG_RE.search(line)
            and _SURICATA_END_RE.search(line)
            and _content_is_well_formed(line)
        ):
            bad.append(marked_cut(line, 80))
    if bad:
        return f"sanity check failed for {len(bad)} line(s); first: {bad[0]}"
    return None


# Unused-import suppressors keep the module focused.
_ = (datetime, UTC)
