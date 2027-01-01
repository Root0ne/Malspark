"""Per-section evidence bundles — the Composer's anti-hallucination boundary.

The section-wise Report Composer authors one report section per LLM
call. Each call must see ONLY the evidence relevant to its section, so it can
cite real artifacts and cannot borrow (or invent) content from another section.
``bundle_for(section, ...)`` assembles that tight slice from three sources:

  - ISR claims (``report`` deterministic fields + ``isr_reports``),
  - captured tool outputs (``technical_evidence``),
  - deterministic facts already on the report.

A bundle is a plain dict of strings/lists ready to drop into a prompt. When a
bundle is empty the Composer must state the section's absence explicitly rather
than fabricate — see other/docs/report-reference/ ("state absence explicitly").
"""

from __future__ import annotations

import ipaddress
import re
import weakref
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from malspark.analysis.launch_facts import given_names_facts
from malspark.analysis.sandbox_sections import ItemIndex, split_qualifier
from malspark.reporting import tool_kinds
from malspark.reporting.dedupe import distinct_processes
from malspark.reporting.judge_decision import judge_stated_the_verdict
from malspark.reporting.models import (
    MalwareReport,
    NetworkDomain,
    NetworkIOCs,
    NetworkIP,
    NetworkURL,
    is_open_question_section,
)
from malspark.reporting.tactic_sections import sections_about
from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY, flow_row_read, section_id
from malspark.schemas.signature_indicators import PROCESS
from malspark.tools.strings import URL_MAY_END_EARLIER

# Section keys the Composer authors. Kept as plain strings (not an enum) so the
# Composer can iterate a config-driven subset per malware type.
SECTIONS = (
    "executive_summary",
    "introduction",
    "execution_flow",
    "packing_obfuscation",
    "string_resolution",
    "configuration",
    "commands",
    "cli_flags",
    "encryption_scheme",
    "discovery",
    "persistence_detail",
    "evasion_antiforensics",
    "command_and_control",
    "payloads",
    "ransom_note",
    "communications",
    "mitigations",
)

# The ledger tools a sandbox answers through, by their declared kinds
# (``CONSUMER_KINDS``). An execution step the report model marks ``observed``
# has to cite one of their entries.
_SANDBOX_TOOLS = "evidence_bundles.SANDBOX_TOOL_PREFIXES"

# The sandbox answers about the network: a flow table and a capture. Either
# holds the guest's traffic as well as the sample's, so it shows a step was
# observed only when the sandbox attributed a flow to the sample's own tree.
_NETWORK_SANDBOX_TOOLS = "evidence_bundles._NETWORK_SANDBOX_TOOLS"

# The kinds of captured output each technical section is shown, so e.g. the
# encryption bundle never sees network tool output. A tool of one of these
# kinds reaches the section from any server; a tool may also name the sections
# it is shown to in its own declaration (``report_sections``). A function's
# code is shown as decompiled source or as its disassembly, whichever the
# reverser gives. A captured output with no recorded source is routed by its
# tool's name, as it always was (``legacy_tool_names.SECTION_TOOL_HINTS``).
# Decompiled code is read as ``decompile`` whichever tool gave it, a batch's
# included (``tool_kinds.code_family_kind``), and the functions a batch's answer
# lists are shown once each in the run (``function_table``).
_CODE = ("decompile", "function_disassembly")
_SECTION_KINDS: dict[str, tuple[str, ...]] = {
    "packing_obfuscation": ("segments", "anti_analysis_scan", "behaviour_scan"),
    "cli_flags": (*_CODE, "function_analysis", "documentation_completeness", "listing_strings"),
    "encryption_scheme": ("crypto_constants", "emulation", "dataflow"),
    "discovery": ("import_listing", "call_chains", *_CODE),
    "persistence_detail": ("listing_strings", *_CODE, "call_chains"),
    "evasion_antiforensics": ("anti_analysis_scan", "behaviour_scan", *_CODE),
    "ransom_note": ("listing_strings", "iocs_with_context"),
    "communications": ("listing_strings", "iocs_with_context", "call_chains"),
    "command_and_control": ("listing_strings", "iocs_with_context", "call_chains", *_CODE),
    "string_resolution": ("emulation", "call_chains", *_CODE, "listing_strings"),
    "configuration": ("emulation", "dataflow", "crypto_constants", "iocs_with_context", *_CODE),
    "commands": (*_CODE, "function_analysis", "documentation_completeness", "call_chains"),
    "payloads": ("segments", *_CODE, "iocs_with_context"),
    "host_identifiers": ("listing_strings", "iocs_with_context"),
}
# The sections written from the code whose material no tool's kind decides
# (``composer.OWNED_SECTIONS``): no output is routed to them here.
_FROM_LISTINGS = frozenset({"lateral_movement", "impact"})


def reads_code(section: str) -> bool:
    """Whether a section is written from a function's code: one of its kinds is code.

    The introduction and the execution flow read the analysts' claims and no
    tool output; the others read the kinds ``_SECTION_KINDS`` gives them.
    """
    return section in _FROM_LISTINGS or any(
        kind in _CODE for kind in _SECTION_KINDS.get(section, ())
    )


def shown_to_section(section: str, output: dict[str, Any]) -> bool:
    """Whether one captured tool output belongs in a technical section's bundle.

    By the output's recorded source: its tool's declared kind is one the
    section reads, or its declaration names the section. A tool its source
    declares nothing for reaches the sections that read a function's code
    when its name says it lists one (``tool_kinds.undeclared_code_kind``), as
    the function map reads it, or when its answer lists several functions'
    code. Any code is read as the kind its code is
    (``tool_kinds.code_family_kind``): a batch of decompiled functions
    reaches the sections one decompiled function does. With no source, by
    the tool's name, as before.
    """
    by_name = tool_kinds.shown_by_name(section, output)
    if by_name is not None:
        return by_name
    reads = _SECTION_KINDS.get(section, ())
    code = tool_kinds.code_family_kind(output)
    as_code = code in _CODE and code in reads
    facts = tool_kinds.facts_of(output)
    if facts is None:
        return as_code
    return facts.kind in reads or section in facts.report_sections or as_code


# Keyword hints to pull the relevant ISR claims into a technical section.
_SECTION_CLAIM_KEYWORDS: dict[str, tuple[str, ...]] = {
    "packing_obfuscation": ("pack", "unpack", "obfuscat", "entropy", "encoded", "dynamic api"),
    "cli_flags": ("argument", "command-line", "command line", "flag", "parameter", "argv"),
    "encryption_scheme": (
        "encrypt",
        "aes",
        "rsa",
        "rc4",
        "xor",
        "crypto",
        "crypt",
        "cipher",
        "key",
    ),
    "discovery": ("enumerate", "discovery", "drive", "registry query", "system info"),
    "persistence_detail": ("persist", "run key", "scheduled task", "startup", "service", "autorun"),
    "evasion_antiforensics": ("evasion", "anti-", "unhook", "masquerad", "syslog", "shadow"),
    "ransom_note": ("ransom", "note", "readme", "extortion"),
    "communications": (
        "c2",
        "command and control",
        "beacon",
        "exfil",
        "network",
        "http",
        "connect",
    ),
    "command_and_control": (
        "c2",
        "command and control",
        "beacon",
        "exfil",
        "network",
        "http",
        "connect",
        "user-agent",
        "user agent",
    ),
    "string_resolution": (
        "hash",
        "resolve",
        "peb",
        "getprocaddress",
        "loadlibrary",
        "decrypt",
        "string",
        "import",
    ),
    "configuration": (
        "config",
        "campaign",
        "group",
        "key",
        "version",
        "sleep",
        "interval",
        "c2",
        "domain",
        "url",
        "rc4",
        "xor",
        "decrypt",
    ),
    "commands": ("command", "handler", "opcode", "instruction", "dispatch", "switch", "task id"),
    # Generic category words, never a sample's values, and never shown to a
    # model: they pick which analyst claims reach the section's bundle. The
    # prompt-leak test reads what a model is shown, so it does not read this.
    "host_identifiers": (
        "mutex",
        "path",
        "folder",
        "directory",
        "registry",
        "file name",
        "task",
        "pipe",
        "service",
        "user agent",
        "user-agent",
        "marker",
    ),
    "payloads": ("payload", "drop", "carve", "embedded", "stage", "download", "inject", "overlay"),
}

# The sections about hiding and staying. Under a Benign verdict a claim that touches
# their words mostly says what was looked for, so only what the run found opens them.
_HIDING_SECTIONS = frozenset({"packing_obfuscation", "persistence_detail", "evasion_antiforensics"})

# A claim reaches a section by what its analyst classified it as first: its sentence may name
# the act in words no keyword above holds. Which section a tactic belongs to is said in
# ``tactic_sections``; the section of channel rows shares the subject of the prose beside it.
_SAME_SUBJECT = {"communications": "command_and_control"}
# The techniques one section writes about whatever their tactic: each reaches that section
# and not its tactic's.
_SECTION_TECHNIQUES: dict[str, frozenset[str]] = {
    "packing_obfuscation": frozenset({"T1027", "T1140"}),
    "encryption_scheme": frozenset({"T1486"}),
}
_OWN_SECTION = frozenset().union(*_SECTION_TECHNIQUES.values())


# The key of a claim that lists technique ids (``ClaimInForce.technique_ids``), which route
# it; a claim listing none has no such key.
TECHNIQUES = "technique_ids"
# The key of a claim the mediator ruled on at the round limit
# (``ClaimEvidence.limit_rulings``) that holds its evidence without the
# rulings' notes. Their reasons name entries and functions the claim itself
# never cited, so what a section is shown (its claims, the outputs and the
# code they cite) is chosen by this; ``evidence_ref`` carries the notes whole
# to the section's text. A claim with no ruling has no such key.
ROUTED_REF = "routed_ref"
# The key of a claim that is an earlier wording of one beside it: the label of the later one.
# A claim that is none has no such key.
LATER_LABEL = "later_label"
# On a claim a later detonation reported after: the analyst, the claim's number and those
# detonations, a row of ``detonation_scope.list_mark``.
WRITTEN_BEFORE = "written_before"
# How many of a section's claims are left out because the later wording of each is shown.
EARLIER_LEFT_OUT = "earlier_left_out"
# And the values only they hold, by the label of the later wording.
EARLIER_VALUES = "earlier_values"
# A value in a claim: an address, a quoted text, a dotted name, an address of the network, a
# path's last part, a number of two digits and more. An entry's id is none.
_CLAIM_VALUE_RE = re.compile(
    r"""\b0x[0-9a-fA-F]+\b|`[^`\n]{1,80}`|"[^"\n]{1,80}"|\bev_\d+\b"""
    r"""|\b[A-Za-z0-9_-]{1,64}(?:\.[A-Za-z0-9_-]{1,64}){1,8}\b|\b\d{2,20}\b"""
)
# How many of them one claim's line names; the rest are counted.
_EARLIER_NAMED = 8


def without_earlier_wordings(bundle: dict[str, Any]) -> dict[str, Any]:
    """``bundle`` without the claims whose later wording it shows, their number kept beside
    the claims (:data:`EARLIER_LEFT_OUT`); one whose later wording it does not show stays."""
    claims = bundle.get("claims") or []
    shown = {claim.get("label") for claim in claims}
    kept = [c for c in claims if c.get(LATER_LABEL) not in shown or not c.get(LATER_LABEL)]
    if len(kept) == len(claims):
        return bundle
    later = {str(c.get("label")): _routed(c).lower() for c in kept}
    values: dict[str, list[str]] = {}
    for claim in claims:
        label = str(claim.get(LATER_LABEL) or "")
        if claim in kept or label not in later:
            continue
        held = values.setdefault(label, [])
        for match in _CLAIM_VALUE_RE.finditer(_routed(claim)):
            value = match.group().strip('`"')
            if value.startswith("ev_") or value.lower() in later[label] or value in held:
                continue
            held.append(value)
    return {
        **bundle,
        "claims": kept,
        EARLIER_LEFT_OUT: len(claims) - len(kept),
        EARLIER_VALUES: {
            label: [*held[:_EARLIER_NAMED], *_more(held, _EARLIER_NAMED)]
            for label, held in values.items()
            if held
        },
    }


def _more(held: Sequence[Any], shown: int) -> list[str]:
    """``["4 more"]`` where ``held`` has that many past ``shown``, else nothing."""
    return [f"{len(held) - shown} more"] if len(held) > shown else []


def subject_claims(section: str, bundle: Mapping[str, Any]) -> list[str]:
    """The labels of the claims ``section`` is shown because they touch its own subject; none
    for a section shown every claim, or none."""
    if section not in _SECTION_CLAIM_KEYWORDS:
        return []
    return [str(c["label"]) for c in bundle.get("claims") or [] if c.get("label")]


def _routed(claim: Mapping[str, Any]) -> str:
    """The text a claim routes a section by: its sentence and its own evidence."""
    ref = claim.get(ROUTED_REF, claim.get("evidence_ref", ""))
    return f"{claim.get('claim', '')} {ref}"


class NotedRef(str):
    """A claim's evidence with the notes beside it. ``short`` is those notes in a few words, and
    their kinds (``claim_coverage.short_notes``), for where the claim is not shown whole, and
    ``own`` the evidence as its analyst wrote it."""

    short: tuple[str, tuple[str, ...]] = ("", ())
    own: str = ""


def _claims_text(report: MalwareReport, isr_reports: dict[str, Any] | None) -> list[dict[str, str]]:
    """Every claim in force as ``{claim, evidence_ref, agent, label}``, in the answers' order.

    A claim the mediator ruled on at the round limit, one that stands beside a
    later wording of it, or one an objection of the debate names, also holds
    :data:`ROUTED_REF`, its evidence without that note, and one listing technique
    ids holds them (:data:`TECHNIQUES`): both route it. An earlier wording names the label
    of its later one (:data:`LATER_LABEL`), and one a later detonation reported after says
    which (:data:`WRITTEN_BEFORE`). The evidence holds its notes in short too
    (:class:`NotedRef`). The composer renders the fields above, and says
    :data:`WRITTEN_BEFORE` once over the claims.

    ``label`` names the claim by its analyst and its number in the answer in
    force (``claim_coverage.claim_label``): the name the coverage check reads
    a citation of the claim by, and the one the report lists it under when the
    body neither cites nor discusses it.
    """
    import dataclasses

    from malspark.reporting.claim_coverage import (
        claim_label,
        claims_in_force,
        earlier_wordings,
        short_notes,
    )
    from malspark.schemas.isr_models import carried_note, retry_added_marker

    claims = claims_in_force(isr_reports)
    earlier = earlier_wordings(claims)

    def _noted(claim: Any) -> str:
        # A claim a tool-less retry added, or one a revision carried forward
        # unwritten, or one the mediator ruled on at the round limit, says so
        # beside its evidence.
        ref = str(claim.evidence_ref)
        if claim.added_by_retry_in_round is not None:
            ref = f"{ref} ({retry_added_marker(claim.added_by_retry_in_round)})"
        carried = carried_note(claim)
        return f"{ref} ({carried})" if carried else ref

    def _row(claim: Any) -> dict[str, Any]:
        ref = NotedRef(_noted(claim))
        ref.short, ref.own = short_notes(claim), str(claim.evidence_ref)
        row: dict[str, Any] = {
            "claim": claim.claim,
            "evidence_ref": ref,
            "agent": claim.agent,
            "label": claim.label,
        }
        if claim.technique_ids:
            row[TECHNIQUES] = claim.technique_ids
        if claim.written_before:
            row[WRITTEN_BEFORE] = (claim.agent, claim.number, claim.written_before)
        if (claim.agent, claim.number) in earlier:
            row[LATER_LABEL] = claim_label(claim.agent, earlier[(claim.agent, claim.number)])
        if claim.limit_rulings or claim.carried_beside or claim.carried_contested_by:
            # Routed by the evidence it had before the rulings, the values of a later
            # wording it stands beside, or the lines that contested it, were noted.
            row[ROUTED_REF] = _noted(
                dataclasses.replace(
                    claim, limit_rulings=(), carried_beside="", carried_contested_by=()
                )
            )
        return row

    return [_row(claim) for claim in claims]


def _word_starts(text: str) -> Iterator[int]:
    """Where each word of ``text`` starts, in order, one at a time.

    A word starts at a letter or digit that follows anything else, and inside
    a run of letters where the case says a new word begins: ``CryptEncrypt``
    is two words, ``HTTPRequest`` is ``HTTP`` and ``Request``. One pass, and
    nothing kept beside the text: the reader stops at its first match.
    """
    prev = ""
    for index, char in enumerate(text):
        if char.isalnum() and (
            not prev.isalnum()
            or (prev.islower() and char.isupper())
            or (
                prev.isupper()
                and char.isupper()
                and index + 1 < len(text)
                and text[index + 1].islower()
            )
        ):
            yield index
        prev = char


# A keyword this long is a stem that names its subject inside a compound
# word too (``obfuscat`` in ``deobfuscation``, ``string`` in ``stackstrings``);
# a shorter one turns up inside unrelated words by chance (``rsa`` in
# ``rehearsal``, ``c2`` in ``0xc2c4``) and matches only where a word begins or
# ends.
_STEM_LENGTH = 6
# A keyword shorter than this names nothing at a word's end: ``c2`` ends
# ``toc2`` and ``epic2`` by chance, while ``rc4`` in ``ARC4`` and ``key`` in
# ``pubkey`` carry enough letters to be a compound's last part. A shorter
# keyword still matches where a word begins and as a whole word.
_END_LENGTH = 3

# A run of letters and digits (no underscore): the unit a word end is read in.
_RUN = re.compile(r"[^\W_]+")
# A run that is a number written in hex: ``0xc2c4``, ``0C2C4h``, or a bare run
# of eight or more hex digits holding both a digit and a letter. No keyword
# starts or ends inside one.
_HEX_RUN = re.compile(
    r"0x[0-9a-f]+|[0-9][0-9a-f]*h|(?=[0-9a-f]*[0-9])(?=[0-9a-f]*[a-f])[0-9a-f]{8,}",
    re.IGNORECASE,
)
# What may follow a short keyword that ends a word: a plural, a verb's
# ending, an agent noun, or an API name's character-set or extended suffix
# (``schtasks``, ``apihashing``, ``repacked``, ``createmutexw``).
_END_SUFFIXES = ("", "s", "es", "d", "ed", "ing", "er", "ers", "w", "a", "ex", "exw", "exa")
# Ordinary words that end with a short keyword by chance: a keyword at their
# end names nothing (``key`` in ``monkey``, ``rsa`` in ``versa``).
_NOT_COMPOUNDS = frozenset(
    {
        "monkey",
        "donkey",
        "turkey",
        "hockey",
        "jockey",
        "whiskey",
        "lackey",
        "versa",
        "footnote",
    }
)


def _ends_with_keyword(run: str, keywords: tuple[str, ...]) -> bool:
    """Whether a lowered run ends with one of ``keywords`` and one of ``_END_SUFFIXES``."""
    for suffix in _END_SUFFIXES:
        if suffix and not run.endswith(suffix):
            continue
        stem = run[: len(run) - len(suffix)] if suffix else run
        if stem in _NOT_COMPOUNDS:
            continue
        if any(stem.endswith(k) for k in keywords):
            return True
    return False


def mentions(text: str, keywords: tuple[str, ...]) -> bool:
    """Whether ``text`` holds one of ``keywords`` as a word, a word's prefix or a word's end.

    A keyword shorter than ``_STEM_LENGTH`` matches where a word begins, as a
    whole word or its prefix (``rsa`` in ``RSA1`` and ``rsaenh``, ``key`` in
    ``KeyBlob``), or where a word ends, a plural, verb, agent or API suffix
    allowed after it (``rc4`` in ``ARC4``, ``key`` in ``pubkey``, ``http`` in
    ``winhttp``, ``task`` in ``schtasks``, ``hash`` in ``apihashing``,
    ``mutex`` in ``createmutexw``); a keyword of one or two characters
    matches only where a word begins (``c2`` in ``C2Server``, not in
    ``toc2``); never inside a word (``rsa`` in ``rehearsal``, ``aes`` in
    ``caesar``), never in an ordinary word that
    ends with it by chance (``key`` in ``monkey``), and never starting or
    ending inside a number written in hex (``c2`` in ``0xC2C4``). A longer
    one matches anywhere, as it always did. Case is ignored. Linear in the
    text for a given keyword list.
    """
    if not keywords:
        return False
    # Lowered one character at a time, so every index still names the same
    # character (a few characters lower to two).
    lowered = "".join(c.lower() if len(c.lower()) == 1 else c for c in text)
    stems = [k for k in keywords if len(k) >= _STEM_LENGTH]
    if any(k in lowered for k in stems):
        return True
    short = tuple(k for k in keywords if len(k) < _STEM_LENGTH)
    if not short:
        return False
    # A keyword written with a space or a dash spans runs: read where a word starts.
    words = tuple(k for k in short if k.isalnum() and len(k) >= _END_LENGTH)
    for found in _RUN.finditer(text):
        run = found.group(0)
        if _HEX_RUN.fullmatch(run):
            continue
        at = found.start()
        if any(lowered.startswith(short, at + offset) for offset in _word_starts(run)):
            return True
        if words and _ends_with_keyword(lowered[at : found.end()], words):
            return True
    return False


def _classified_for(claim: Mapping[str, Any], section: str) -> bool:
    """Whether a technique the claim lists is one ``section`` writes about (:func:`_is_about`)."""
    return any(_is_about(section, str(tid)) for tid in claim.get(TECHNIQUES) or ())


def _filter_claims(
    claims: list[dict[str, Any]], keywords: tuple[str, ...], section: str = ""
) -> list[dict[str, Any]]:
    """The claims shown to ``section``, in the answers' order: by the technique each lists and
    its tactic (:func:`_classified_for`), and by ``keywords`` for one that is not."""
    return [
        claim
        for claim in claims
        if mentions(_routed(claim), keywords) or (section and _classified_for(claim, section))
    ]


def _section_claims(claims: list[dict[str, Any]], section: str) -> list[dict[str, Any]]:
    """The claims ``section`` is shown (:func:`_filter_claims`), by its own words."""
    return _filter_claims(claims, _SECTION_CLAIM_KEYWORDS.get(section, ()), section)


def cited_entry_ids(claims: list[dict[str, str]]) -> set[str]:
    """The ledger entry ids the claims cite, in their text or their evidence."""
    from malspark.schemas.evidence import entry_ids_in

    cited: set[str] = set()
    for claim in claims:
        cited |= entry_ids_in(_routed(claim))
    return cited


def cited_undeclared_output(
    output: dict[str, Any], cited: set[str], index: dict[str, Any] | None
) -> bool:
    """Whether a captured output of a tool its source declares no kind for is cited.

    The analysts' citation decides where such an output goes: a section whose
    claims cite its entry is shown it, as a section is shown a declared kind
    it reads. Routing only. The output's entry is the job-wide call number
    the capture carries (``LedgerEntry.to_captured``), and it is held to the
    report's evidence index: the indexed entry must name the same tool and
    agent, or the output is not routed. A tool whose kind the platform alone
    read is no declared one: its kind routes it, and a citation does as well.
    A declared tool, and an output with no recorded source, are routed by
    :func:`shown_to_section` alone.
    """
    if not cited or index is None:
        return False
    if tool_kinds.source_of(output) is None:
        return False
    if tool_kinds.facts_of(output) is not None and not tool_kinds.kind_was_read(output):
        return False
    from malspark.schemas.evidence import format_entry_id

    seq = output.get("seq")
    # An output that carries no call number names no entry.
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        return False
    entry_id = format_entry_id(seq + 1)
    row = index.get(entry_id)
    if entry_id not in cited or row is None:
        return False
    return str(getattr(row, "tool", "")) == str(output.get("tool_name") or "") and str(
        getattr(row, "agent", "")
    ) == str(output.get("agent_id") or "")


def _filter_tool_outputs(
    technical_evidence: dict[str, list[dict[str, Any]]] | None,
    section: str,
    cited: set[str] | None = None,
    index: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    """The captured outputs a section is shown as items of their own.

    A batch's answer is not one of them: its functions are shown once each,
    run-wide (:func:`function_table`), and only what is embedded beside it
    is an item here. ``output`` is an answer's own text, and the text embedded
    beside it a key of its own, held only where there is one. ``entry`` is the
    ledger entry the answer is, ``""`` where ``index`` names none for it, and
    is there only where an ``index`` was handed. A repeat's is the entry that
    holds its answer, which is the one to cite.
    """
    from malspark.schemas.evidence import repeat_holders

    if not technical_evidence:
        return []
    holders = repeat_holders((index or {}).values())

    def _entry(output: dict[str, Any], rows: dict[str, Any]) -> str:
        entry_id = _indexed_entry(output, rows)
        return holders.get(entry_id, entry_id)

    picked: list[dict[str, str]] = []
    for outputs in technical_evidence.values():
        for o in outputs or []:
            name = str(o.get("tool_name", ""))
            if shown_to_section(section, o) or cited_undeclared_output(o, cited or set(), index):
                batch = bool(tool_kinds.function_parts(o))
                embedded = str(o.get("embedded_text") or "")
                if batch and not embedded:
                    continue
                picked.append(
                    {
                        "tool": name,
                        "symbol": str(o.get("symbol") or ""),
                        **({"entry": _entry(o, index)} if index is not None else {}),
                        # Whole: the composer selects what a request shows of it
                        # where the section's window does not hold it.
                        "output": "" if batch else str(o.get("output") or ""),
                        **({"embedded_text": embedded} if embedded else {}),
                    }
                )
    return picked


# The section a function's code is shown in when no claim of any section that
# reads code cites its entry or names the function. No composed section owns
# the code listings (they fall through to the figure appendix) or "Functions
# examined" (a measured block of the evidence appendix); ``commands`` is the
# section whose reading leads with a function's code and the function-level
# analysis beside it (``_SECTION_KINDS``), so it is the code's home.
CODE_HOME_SECTION = "commands"
# The sections that read a function's code, in report order.
_CODE_SECTIONS = tuple(s for s in SECTIONS if "decompile" in _SECTION_KINDS.get(s, ()))
# An address a claim writes (``0x`` and hex digits), and a decompiler's own name
# for a function, which a claim names a function by.
_CLAIMED_ADDRESS_RE = re.compile(r"\b0x([0-9a-fA-F]{1,16})\b")


@dataclass
class FunctionCode:
    """One function's code, shown once in the run, with every entry it was read in.

    ``key`` is the function in one spelling (``core.undeclared_tools.
    function_key``); ``cites`` the entries and the function, in the ledger's
    form for a part of an entry; ``shown_in`` the sections that show the code,
    every other section that reads code listing it by one line; ``reaches``
    the sections its answers were shown to.
    """

    key: str
    where: str
    tool: str
    code: str
    cites: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    reaches: list[str] = field(default_factory=list)
    shown_in: list[str] = field(default_factory=list)
    # The claim in force that names the function, by its label and its start.
    claimed: tuple[str, str] = ("", "")


def function_table(
    report: MalwareReport,
    technical_evidence: dict[str, list[dict[str, Any]]] | None = None,
    isr_reports: dict[str, Any] | None = None,
) -> list[FunctionCode]:
    """Every function a batch's answer listed, once each, and the sections that show its code.

    One row for each distinct body of each function, the function in one
    spelling (``0x1360bc03868``, ``1360bc03868`` and ``FUN_1360bc03868`` are
    one), with the citation of every entry that listed it: an entry is cited
    only where the report's evidence index names the same tool and agent for
    it (:func:`cited_undeclared_output` holds a routed output to the same).
    A body a single decompile's answer already shows is not repeated. A
    function's code is shown in each section a claim of which names it (its
    address, its decompiler name, or an offset from an image base the run
    states), or cites its entry naming none of that entry's functions
    (:func:`_claimed_rows`); one no claim points at is shown in
    :data:`CODE_HOME_SECTION`. A section is also shown the code of every
    function the code it is shown calls, at any depth (:func:`_show_called`).
    Linear in the answers, the claims and the code shown.
    """
    from malspark.core.undeclared_tools import (
        ANSWER_CUT_NOTE,
        code_text,
        function_address,
        function_key,
    )

    tech_ev = technical_evidence if technical_evidence is not None else report.technical_evidence
    index = _index_of(report)
    rows: dict[tuple[str, str], FunctionCode] = {}
    singles: set[str] = set()
    for outputs in (tech_ev or {}).values():
        for o in outputs or []:
            if o.get("ok") is False:
                continue
            parts = tool_kinds.function_parts(o)
            if not parts:
                if tool_kinds.code_family_kind(o):
                    singles.add(code_text(o.get("output")).strip())
                continue
            entry_id = _indexed_entry(o, index)
            reaches = [s for s in _CODE_SECTIONS if shown_to_section(s, o)]
            for part in parts:
                row = rows.setdefault(
                    (function_key(part.where), part.code),
                    FunctionCode(
                        function_key(part.where),
                        part.where,
                        str(o.get("tool_name", "")),
                        part.code,
                    ),
                )
                cite = tool_kinds.part_citation(entry_id, part) if entry_id else ""
                if cite and cite not in row.cites:
                    row.cites.append(cite)
                if (part.answer_cut or part.cut) and ANSWER_CUT_NOTE not in row.notes:
                    row.notes.append(ANSWER_CUT_NOTE)
                row.reaches.extend(s for s in reaches if s not in row.reaches)
    table = [row for row in rows.values() if row.code.strip() not in singles and row.reaches]
    if not table:
        return []
    claims = _claims_text(report, isr_reports)
    bases = _stated_bases(tech_ev)
    by_address: dict[int, list[FunctionCode]] = {}
    by_entry: dict[str, list[FunctionCode]] = {}
    for row in table:
        address = function_address(row.where)
        if address is not None:
            by_address.setdefault(address, []).append(row)
        for entry_id in dict.fromkeys(cite.split(" ", 1)[0] for cite in row.cites):
            by_entry.setdefault(entry_id, []).append(row)
    for claim in claims:
        # The later of two wordings; the first claim that names the function.
        if claim.get(LATER_LABEL):
            continue
        for address in _named_functions(str(claim["claim"])):
            for at in (address, *(address + base for base in bases)):
                for row in by_address.get(at, ()):
                    if not row.claimed[0]:
                        row.claimed = (str(claim.get("label") or ""), str(claim["claim"]))
    section_claims = {section: _section_claims(claims, section) for section in _CODE_SECTIONS}
    for section, picked in section_claims.items():
        for claim in picked:
            for row in _claimed_rows(claim, by_address, by_entry, bases):
                if section in row.reaches and section not in row.shown_in:
                    row.shown_in.append(section)
    singles_shown = _single_code_shown(tech_ev, section_claims, index)
    _show_called(table, by_address, singles_shown)
    homed = False
    for row in table:
        if not row.shown_in:
            home = CODE_HOME_SECTION if CODE_HOME_SECTION in row.reaches else row.reaches[0]
            row.shown_in.append(home)
            homed = True
    if homed:
        _show_called(table, by_address, singles_shown)
    return table


def _single_code_shown(
    technical_evidence: dict[str, list[dict[str, Any]]] | None,
    section_claims: dict[str, list[dict[str, str]]],
    index: dict[str, Any],
) -> dict[str, list[str]]:
    """Per section that reads code, the code of each single decompile it is shown as a tool answer.

    The answers :func:`_filter_tool_outputs` gives the section that hold one
    listing (a batch's functions are rows of :func:`function_table`).
    """
    from malspark.core.undeclared_tools import code_text

    out: dict[str, list[str]] = {section: [] for section in section_claims}
    cited = {section: cited_entry_ids(picked) for section, picked in section_claims.items()}
    for outputs in (technical_evidence or {}).values():
        for o in outputs or []:
            if o.get("ok") is False or tool_kinds.function_parts(o):
                continue
            if not tool_kinds.code_family_kind(o):
                continue
            code = code_text(o.get("output"))
            for section in section_claims:
                if shown_to_section(section, o) or cited_undeclared_output(
                    o, cited[section], index
                ):
                    out[section].append(code)
    return out


def _show_called(
    table: list[FunctionCode],
    by_address: dict[int, list[FunctionCode]],
    singles_shown: dict[str, list[str]],
) -> None:
    """Show each section the code of every function the code it is shown calls, at any depth.

    A section shown a function's code reads the calls in it, and is the one
    that describes what those calls do: a callee's code shown only in another
    section left it with a body it could name and not read (T-379). The code
    a section is shown is its rows of ``table`` and its single decompiles
    (:func:`_single_code_shown`); a function it names by its decompiler name
    or its whole address is shown too, where the section reads its answers.
    No image base is added: code names a function at its address as loaded.
    No depth bounds it: a callee's callees are read for the same reason.
    Linear in the code each section is shown.
    """
    for section, singles in singles_shown.items():
        queue = [row.code for row in table if section in row.shown_in]
        queue.extend(singles)
        while queue:
            for address in _named_functions(queue.pop()):
                for row in by_address.get(address, ()):
                    if section in row.reaches and section not in row.shown_in:
                        row.shown_in.append(section)
                        queue.append(row.code)


def _claimed_rows(
    claim: dict[str, str],
    by_address: dict[int, list[FunctionCode]],
    by_entry: dict[str, list[FunctionCode]],
    bases: tuple[int, ...],
) -> list[FunctionCode]:
    """The functions one claim points a section at, whose code the section is shown.

    Each function the claim names (its address, its decompiler name, or an
    offset from a stated image base). Of each entry it cites, only the
    functions it names when it names any of them: the entry's others are
    listed by a line. An entry it cites without naming any of its functions
    gives all of them, so the code it was pointed at is shown.
    """
    from malspark.schemas.evidence import entry_ids_in

    text = _routed(claim)
    picked: dict[int, FunctionCode] = {}
    for address in _named_functions(text):
        for at in (address, *(address + base for base in bases)):
            picked.update((id(row), row) for row in by_address.get(at, ()))
    named = set(picked)
    for entry_id in sorted(entry_ids_in(text)):
        rows = by_entry.get(entry_id, [])
        if not any(id(row) in named for row in rows):
            picked.update((id(row), row) for row in rows)
    return list(picked.values())


def _indexed_entry(output: dict[str, Any], index: dict[str, Any]) -> str:
    """The entry a captured output's call number names, when the index names its tool and agent."""
    from malspark.schemas.evidence import format_entry_id

    seq = output.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        return ""
    entry_id = format_entry_id(seq + 1)
    row = index.get(entry_id)
    if row is None:
        return ""
    same_tool = str(getattr(row, "tool", "")) == str(output.get("tool_name") or "")
    same_agent = str(getattr(row, "agent", "")) == str(output.get("agent_id") or "")
    return entry_id if same_tool and same_agent else ""


def _named_functions(text: str) -> set[int]:
    """The addresses a claim's text names: ``0x`` and hex digits, and decompiler names."""
    from malspark.core.undeclared_tools import auto_name_pattern

    named = {int(m.group(1), 16) for m in _CLAIMED_ADDRESS_RE.finditer(text)}
    named.update(int(m.group(1), 16) for m in auto_name_pattern().finditer(text))
    return named


def _stated_bases(technical_evidence: dict[str, list[dict[str, Any]]] | None) -> tuple[int, ...]:
    """The image bases the run's answers state, an offset from which names a function too."""
    from types import SimpleNamespace

    from malspark.pipeline.validation import image_bases_in

    return image_bases_in(
        SimpleNamespace(output=str(o.get("output") or ""))
        for outputs in (technical_evidence or {}).values()
        for o in outputs or []
    )


def _function_code(section: str, table: list[FunctionCode]) -> list[dict[str, Any]]:
    """The functions whose code ``section`` shows, each once, whole."""
    return [
        {
            "tool": row.tool,
            "symbol": row.where,
            "output": row.code,
            "cites": list(row.cites),
            "notes": list(row.notes),
        }
        for row in table
        if section in row.shown_in
    ]


def _function_index(section: str, table: list[FunctionCode]) -> list[dict[str, Any]]:
    """One row for each function another section shows the code of: where it is, and how big."""
    return [
        {
            "symbol": row.where,
            "cites": list(row.cites),
            "chars": len(row.code),
            "shown_in": list(row.shown_in),
            **({"claimed": row.claimed} if row.claimed[0] else {}),
        }
        for row in table
        if section in row.reaches and section not in row.shown_in
    ]


# The section facts whose values are the platform's own citations (an entry
# id and its tool), which the composer shows readable. Every other fact is the
# sample's or a tool's text, and every ledger id in it is written out
# (``composer._fact_line``), as the pack writes the sample's text.
# The limitations fact naming each failed call a later call redid
# (``composer_pro._redone_calls``) is one of them: entry ids of their own
# shape and the platform's words, no tool's text.
REDONE_CALLS_FACT = "failed_calls_redone"
# The limitations inventory's rows and open questions the limitations' writer is shown
# (``composer_pro.measured_limitation_facts``): the platform's words and citations, every
# ledger id in a tool's name, a recorded reason or an analyst's question written out.
MEASURED_LIST_FACT = "measured_list"
NOT_PRINTED_FACT = "measured_rows_not_printed"
LISTED_QUESTIONS_FACT = "open_questions_whose_routines_have_listed_code"
OTHER_QUESTIONS_FACT = "open_questions_other"
PLATFORM_CITED_FACTS: frozenset[str] = frozenset(
    {
        "sandbox_entries",
        "string_entries",
        "crypto_finding_entries",
        REDONE_CALLS_FACT,
        MEASURED_LIST_FACT,
        NOT_PRINTED_FACT,
        LISTED_QUESTIONS_FACT,
        OTHER_QUESTIONS_FACT,
    }
)
# The network values whose row stands on an analyst's list alone (its source): those no
# answered entry is known to hold and the judge kept none of, and those one of them names.
LISTED_NETWORK_FACT = "network_values_only_an_analyst_listed"
NAMED_NETWORK_FACT = "network_values_an_analyst_listed_and_an_entry_or_the_judge_names"
# The section facts no parser read, by whose they are: the composer writes each group, and
# what was read (:data:`READ_FACTS`), under its own heading, and a key in none of them under
# the record's, which is true of any. The judge's are its own only where this report's
# decision holds them (:func:`judge_stated`).
_DECIDED_FACTS = frozenset({"verdict", "top_ttps", "ttps", "published_techniques"})
_RATED_FACTS = frozenset(
    {
        "confidence",
        "verdict_confidence",
        "family_confidence",
        "category",
        "severity",
        "business_impact",
        "likely_targets",
    }
)
# What the platform prints under a section's text, which the writer cannot see: a text that says
# the report leaves it out is contradicted by the table under it.
PRINTED_UNDER_FACT = "printed_under_your_text"
_FILES_PRINTED_UNDER = (
    "the platform prints a table of dropped_files and carved_payloads, of every detonation, under "
    "your text, with names, sizes and digests, and says of the rows it leaves out where they "
    "stand: do not write that the report does not list or name the files"
)
JUDGED_FACTS: frozenset[str] = _DECIDED_FACTS | _RATED_FACTS | {"family"}
LISTED_FACTS: frozenset[str] = frozenset({"persistence_assessed", LISTED_NETWORK_FACT})
# The facts that are technique ids a rule's author tagged the rule with, and the bundle's key
# for what the run decided of each.
RULE_FACTS = ("discovery_techniques", "evasion_techniques")
RULE_DECISIONS = "rule_decisions"
RECORD_FACTS: frozenset[str] = frozenset(
    {
        "limitations_recorded",
        "open_questions",
        "no_sandbox_observation",
        "degraded_run",
        "verdict_not_assessed",
        NAMED_NETWORK_FACT,
        REDONE_CALLS_FACT,
        MEASURED_LIST_FACT,
        NOT_PRINTED_FACT,
        LISTED_QUESTIONS_FACT,
        OTHER_QUESTIONS_FACT,
        PRINTED_UNDER_FACT,
    }
)
# The bundle's key for the facts the judge stated in this report.
JUDGE_FACTS = "judge_facts"
# The fact mapping each of the sample's values to the entries holding it
# (:func:`value_entries`): its values are the sample's, its ids the platform's.
VALUE_HOLDERS_FACT = "entries_holding"
# The fact saying whose the traffic of each url, domain and ip is (:func:`_traffic_makers`).
TRAFFIC_MAKERS_FACT = "traffic_made_by"
# What it says of a value no sandbox recorded traffic to.
NO_TRAFFIC_RECORDED = "no traffic recorded: the value is read in the file or in an analyst's answer"


# The fact naming the files of a launcher's archive, whose names are the platform's.
PLATFORM_NAMES_FACT = "names_the_platform_gave"


def binary_facts(report: MalwareReport) -> dict[str, Any]:
    """What the binary demonstrably *is*, straight from the parsers.

    Every bundle carries this. The reason is a defect observed on 2026-07-28:
    the conclusion asserted the sample was a .NET executable calling
    ``_CorExeMain`` from ``mscoree.dll`` on a binary whose identity section read
    "Microsoft Visual C++ 2015-2022" and whose import table named eleven native
    DLLs and no ``mscoree`` at all.

    The claim came from the static analyst. The conclusion bundle passed that
    claim through and carried only verdict/severity/confidence/degraded as
    facts, so nothing in the prompt could contradict it — the section was
    grounded in claims, and claims are themselves LLM output. Bundle isolation
    is what keeps each call small enough for the local model to stay coherent;
    it must not also remove the evidence that falsifies a wrong claim.

    Kept deliberately small so it does not crowd out the section's own
    evidence: what the file is, what built it, whether it is signed, the
    DLLs it actually imports, and, where a launcher's archive was submitted,
    the names the platform gave the sample and the launch script in it.
    """
    identity = report.identity
    static = report.static
    dlls: list[str] = []
    partial: list[str] = []
    if static is not None:
        seen: set[str] = set()
        # The delay-load table is the binary's imports as surely as the
        # import table is: a list without it is not the complete list.
        partial = list(static.imports_partial)
        for row in [*static.imports, *static.delay_imports]:
            name = (row.dll or "").lower()
            if name and name not in seen:
                seen.add(name)
                dlls.append(name)

    signing = identity.signing
    unread = f"not checked: {signing.not_checked}" if signing.not_checked else "not checked"
    facts: dict[str, Any] = {
        "file_type": identity.file_type,
        "platform": identity.platform,
        "language_or_compiler": identity.language_or_compiler,
        # Unsigned is a fact only where a signing check looked.
        "is_signed": signing.is_signed or (False if signing.evidence_id else unread),
    }
    if signing.is_signed:
        # A signature that is there is not one that was verified.
        valid = signing.signature_valid
        facts["signature_valid"] = "not verified" if valid is None else valid
    if signing.signer_subject:
        facts["signer"] = signing.signer_subject
    if static is not None and static.pdb_path:
        # The linker's own build path. On the observed failure this named
        # BdUserHost — a native product — while the prose claimed .NET.
        facts["pdb_path"] = static.pdb_path
    if dlls:
        ordered = sorted(dlls)
        # Completeness is stated, and only when it is true. The first pass at
        # this shipped the list unqualified, and the model treated absence from
        # it as unproven: it kept a static-analyst claim that the binary loads
        # `mscoree.dll` while the list plainly did not contain it, and
        # reconciled the two into "a VC++ binary that is also a .NET wrapper".
        # The list is shown whole: no count cuts a fact the section is
        # grounded in, and the composer accounts for the window it takes
        # (``ReportComposer._room_chars``). It is complete when an answer read
        # the import tables whole (``StaticAnalysis.imports_partial``); a list
        # read only from shortened, truncated or damaged answers says so and
        # why, and an absence from it refutes nothing.
        if partial:
            facts[f"imported_dlls (partial list, {len(ordered)} read; {'; '.join(partial)})"] = (
                ordered
            )
        else:
            facts[f"imported_dlls (complete list, {len(ordered)} total)"] = ordered
        # Stated as its own fact rather than left to be inferred from the list.
        # Deliberately named for what is actually measured: a binary that does
        # not import the CLR shim is not thereby proven managed-code-free, but
        # "does not import mscoree.dll" is exactly true and is what refutes the
        # specific claim that it calls `_CorExeMain` from it. Its absence from a
        # partial list is not known, so it is then stated only when present.
        if not partial or "mscoree.dll" in dlls:
            facts["imports_dotnet_runtime (mscoree.dll)"] = "mscoree.dll" in dlls
    given = given_names_facts(report.platform_given_names)
    if given:
        # Every section reads claims on a detonation's rows, so each is told
        # which names in them the platform's launcher gave.
        facts[PLATFORM_NAMES_FACT] = given
    return facts


def bundle_for(
    section: str,
    report: MalwareReport,
    technical_evidence: dict[str, list[dict[str, Any]]] | None = None,
    isr_reports: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return the isolated evidence slice for ``section``.

    Keys: ``claims`` (relevant ISR claims), ``tool_outputs`` (the captured tool
    outputs of the kinds the section reads, from any server:
    :func:`shown_to_section`; and the output of a tool its source declares
    nothing for when a claim of the section cites its entry:
    :func:`cited_undeclared_output`), ``facts`` (deterministic report data for the
    section), :data:`JUDGE_FACTS` (which of them the judge stated, where the
    section has any that it may have), and ``binary`` (what the file
    demonstrably is — see :func:`binary_facts`).

    ``binary`` is separate from ``facts`` on purpose. :func:`is_empty` keys off
    ``facts``, and it is what makes the Composer skip a section instead of
    inventing one; a block that is present on every bundle would make every
    bundle look non-empty and defeat that.
    """
    from malspark.core.undeclared_tools import code_parts_read

    with code_parts_read():
        return _bundle_for(section, report, technical_evidence, isr_reports)


def technique_line(mapping: Any) -> str:
    """``<id> <name>``, a published technique as a bundle lists it, with its detonations' mark.

    A technique a further detonation's signatures tag says so in brackets,
    in the words every surface writes a technique's mark in
    (``detonation_marks.technique_words``): the later detonation and its
    launch, and the job's own detonation too where its signatures tag it,
    each with the signatures that tag it. One with no mark is its id and name
    alone.
    """
    from malspark.reporting.detonation_marks import technique_words

    line = f"{mapping.technique_id} {mapping.technique_name}"
    said = technique_words(mapping.technique_id, getattr(mapping, "observed_in", None) or ())
    return f"{line} ({said})" if said else line


# How many groups of like commands a cut process table is given, and how much of a line.
_COMMAND_GROUPS = 12
_GROUP_LINE_CHARS = 120


# The key says which processes the groups count: those outside the sample's tree are in neither.
_COMMAND_SIDES: tuple[tuple[bool | None, str], ...] = (
    (True, "like_commands_in_the_sample_s_process_tree"),
    (None, "like_commands_of_processes_the_report_does_not_place"),
)


def _of_all(part: int, whole: int, whose: str) -> str:
    return f"all {whole:,}" if part == whole else f"{part:,} of {whose} {whole:,}"


def _commands_of_cut_processes(section: Any, report: MalwareReport) -> dict[str, Any]:
    """Beside a further detonation's process table that is cut: its groups of like commands,
    counted over every row (``further_detonations.command_groups``); ``{}`` for any other.

    Each stands beside the whole count of its image, which holds commands of other kinds too.
    """
    from malspark.reporting.further_detonations import command_groups, detonation_runs
    from malspark.reporting.ledger_report import DETONATION_SECTION_MARK, detonation_of_section
    from malspark.utils.marked_cut import marked_cut

    name = detonation_of_section(section.key)
    if not section.text or section.key != f"sandbox_processes{DETONATION_SECTION_MARK}{name}":
        return {}
    out: dict[str, Any] = {}
    for run in detonation_runs(report):
        if run.name != name:
            continue
        folders = {(re.split(r"[\\/]", one.image)[-1], one.image) for one in run.images}
        shared = Counter(name for name, _image in folders)
        for side, key in _COMMAND_SIDES:
            groups = command_groups(run, side)
            said = []
            for image, line in groups[:_COMMAND_GROUPS]:
                file = re.split(r"[\\/]", image.image)[-1]
                program = file if shared[file] == 1 else image.image
                over = f", over {line.tasks:,} tasks" if line.tasks > 1 else ""
                said.append(
                    f"{_of_all(line.more + 1, len(image.lines), 'the')} different "
                    f"{marked_cut(program, _GROUP_LINE_CHARS)} command lines are like "
                    f'"{marked_cut(line.text, _GROUP_LINE_CHARS)}", '
                    f"{_of_all(line.times, image.processes, 'its')} processes{over}"
                )
            if more := len(groups) - len(said):
                said.append(f"{more:,} more group{'s' if more > 1 else ''} not shown")
            if said:
                out[key] = said
    return out


def _bundle_for(
    section: str,
    report: MalwareReport,
    technical_evidence: dict[str, list[dict[str, Any]]] | None = None,
    isr_reports: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """:func:`bundle_for`, each answer read once (``core.undeclared_tools.code_parts_read``)."""
    all_claims = _claims_text(report, isr_reports)
    tech_ev = technical_evidence if technical_evidence is not None else report.technical_evidence
    # Prepended to every section's facts, so no section can contradict what the
    # binary demonstrably is. See ``binary_facts``.
    base = binary_facts(report)

    if section == "executive_summary":
        return {
            "claims": all_claims,
            "tool_outputs": [],
            "binary": base,
            "facts": {
                "verdict": verdict_said(report),
                "confidence": (
                    None
                    if report.overall_confidence is None
                    else round(report.overall_confidence, 2)
                ),
                "category": report.malware_category,
                "severity": report.severity.rating if report.severity else None,
                "top_ttps": [technique_line(m) for m in report.ttp_mappings],
            },
            JUDGE_FACTS: judge_stated(report),
        }
    if section == "introduction":
        return {
            "claims": all_claims,
            "tool_outputs": [],
            "binary": base,
            # Identity stays in ``facts`` here, duplicating part of ``base``,
            # because it is this section's actual subject — not cross-cutting
            # context. ``is_empty`` ignores ``binary``, so moving these out
            # would make the introduction skip itself on any report with no
            # category and no family, which is most static-only runs.
            # ``_bundle_text`` drops the duplicate lines when it renders.
            "facts": {
                "file_type": report.identity.file_type,
                "platform": report.identity.platform,
                "language_or_compiler": report.identity.language_or_compiler,
                "category": report.malware_category,
                "family": family_said(report),
            },
            JUDGE_FACTS: judge_stated(report),
        }
    if section == "execution_flow":
        dynamic = report.dynamic
        sandbox_ids = set(sandbox_entry_ids(report))
        tree: list[str] = []
        for root in distinct_processes(dynamic.process_tree if dynamic else []):
            tree.extend(_process_lines(root, 0))
        # Further detonations an agent asked for, each apart, under the launch
        # it was made with: the same tables the evidence appendix draws.
        from malspark.reporting.ledger_report import detonation_of_section

        later = [
            {
                "observed": section.title,
                "rows": [" | ".join(row) for row in section.rows],
                # A table cut to its first rows reads as the whole without this.
                **({"note": section.text} if section.text else {}),
                **_commands_of_cut_processes(section, report),
                "entries": list(section.evidence_ids),
            }
            for section in report.sections
            if detonation_of_section(section.key)
        ]
        return {
            "claims": all_claims,
            "tool_outputs": [],
            "binary": base,
            "facts": {
                "process_tree": tree,
                **_sandbox_start(report),
                "sandbox_entries": [
                    f"{row.id} ({row.tool})"
                    for row in report.evidence_index
                    if row.id in sandbox_ids
                ],
                "exports": list(report.static.exports) if report.static else [],
                **({"later_detonations": later} if later else {}),
                # An Android package's manifest permissions, never its exports.
                **(
                    {"declared_permissions": list(report.static.permissions)}
                    if report.static and report.static.permissions
                    else {}
                ),
            },
        }
    if section == "mitigations":
        net = report.network
        return {
            "claims": all_claims,
            "tool_outputs": [],
            "binary": base,
            "facts": {
                "ttps": [technique_line(m) for m in report.ttp_mappings],
                "persistence": [p.kind for p in report.persistence],
                "persistence_assessed": _assessed_persistence(report),
                **_has_network(net),
                **(_analyst_listed(report, net.domains, net.ips) if net else {}),
            },
            JUDGE_FACTS: judge_stated(report),
        }
    if section in ("communications", "command_and_control"):
        net = report.network
        claims = _section_claims(all_claims, section)
        return _with_functions(
            section,
            {
                "claims": claims,
                "tool_outputs": _filter_tool_outputs(
                    tech_ev, section, cited_entry_ids(claims), _index_of(report)
                ),
                "binary": base,
                "facts": {
                    "domains": _seen(net.domains if net else []),
                    "ips": _seen(net.ips if net else []),
                    "urls": _seen(net.urls if net else []),
                    "user_agents": (net.user_agents if net else []),
                    TRAFFIC_MAKERS_FACT: _traffic_makers(report),
                    VALUE_HOLDERS_FACT: _network_holders(report),
                    **(_analyst_listed(report, net.domains, net.ips, net.urls) if net else {}),
                },
            },
            report,
            tech_ev,
            isr_reports,
        )

    # Generic technical-spine section. These carried ``facts: {}`` until
    # 2026-07-28 — every one of them wrote prose about a subject the report had
    # already measured deterministically, without being shown the measurement.
    # A section describing packing that cannot see ``packer_matches`` has only
    # analyst claims to go on, and that is the same failure mode as the
    # conclusion's.
    claims = _section_claims(all_claims, section)
    facts = _tags_a_claim_carries(_technical_facts(section, report), report, isr_reports)
    return _with_functions(
        section,
        {
            "claims": claims,
            "tool_outputs": _filter_tool_outputs(
                tech_ev, section, cited_entry_ids(claims), _index_of(report)
            ),
            "binary": base,
            "facts": facts,
            "fact_sources": _fact_sources(facts, report, tech_ev),
            RULE_DECISIONS: _rule_decisions(facts, report, isr_reports),
        },
        report,
        tech_ev,
        isr_reports,
    )


def _tags_a_claim_carries(
    facts: dict[str, Any], report: MalwareReport, isr_reports: dict[str, Any] | None
) -> dict[str, Any]:
    """``facts`` with, of the techniques rules are tagged with, those the run itself speaks of.

    A tag is the rule author's word for a pattern, and ordinary code matches many
    rules: a section is handed one only where a claim or a finding in force names the
    technique, its parent or a part of it, or the run stands by it. The rest stay in the table
    of the rule hits. Without an answer in force there is nothing to hold them to. One that
    every claim listing it says is not shown is handed over with those claims beside it
    (:func:`_rule_decisions`), and opens no section by itself.
    """
    from malspark.reporting.claim_coverage import claims_in_force
    from malspark.reporting.judge_decision import standing_techniques

    claims = claims_in_force(isr_reports)
    findings = [
        finding
        for isr in (isr_reports or {}).values()
        for finding in getattr(isr, "findings", None) or []
    ]
    if not (claims or findings) or not any(facts.get(key) for key in RULE_FACTS):
        return facts
    named = [
        *standing_techniques(report),
        *(tid for held in (*claims, *findings) for tid in held.technique_ids),
    ]
    carried = {str(tid).strip().upper().partition(".")[0] for tid in named}
    return {
        key: [tid for tid in value if tid.upper().partition(".")[0] in carried]
        if key in RULE_FACTS and value
        else value
        for key, value in facts.items()
    }


def _tags_not_shown(isr_reports: Mapping[str, Any] | None) -> dict[str, list[str]]:
    """By technique without its part, the claims that list it where each says it is not shown.

    A finding stands on its analyst's claims, so it carries a technique only where one of
    these lists it without that, or none lists it (``rule_match_statements.says_not_shown``).
    """
    from malspark.pipeline.rule_match_statements import says_not_shown
    from malspark.reporting.claim_coverage import claims_in_force

    denied: dict[str, dict[str, None]] = {}
    carried: set[str] = set()
    listing: set[tuple[str, str]] = set()
    for claim in claims_in_force(isr_reports):
        for tid in claim.technique_ids:
            base = tid.strip().upper().partition(".")[0]
            listing.add((claim.agent, base))
            if says_not_shown(claim.claim, tid):
                denied.setdefault(base, {})[claim.label] = None
            else:
                carried.add(base)
    for agent, isr in (isr_reports or {}).items():
        for finding in getattr(isr, "findings", None) or []:
            for tid in finding.technique_ids:
                base = str(tid).strip().upper().partition(".")[0]
                if (agent, base) not in listing:
                    carried.add(base)
    return {base: list(labels) for base, labels in denied.items() if base not in carried}


def _said_not_shown(labels: list[str]) -> str:
    if not labels:
        return ""
    says = "says" if len(labels) == 1 else "each say"
    which = "the only claim that lists it" if len(labels) == 1 else "the claims that list it"
    return f" | {which} {says} it is not shown: {', '.join(labels)}"


def _rule_decisions(
    facts: dict[str, Any],
    report: MalwareReport,
    isr_reports: Mapping[str, Any] | None = None,
) -> dict[str, str]:
    """What the run decided of each technique a rule's tag gives the section, the claims that
    list it where every one of them says it is not shown (:func:`_tags_not_shown`), and where
    the rules tagged with it stand (``rule_match_standing``)."""
    from malspark.reporting.judge_decision import technique_decisions
    from malspark.reporting.rule_match_standing import rules_tagged

    decided = technique_decisions(report)
    not_shown = _tags_not_shown(isr_reports)
    return {
        tid: decided.get(tid.upper(), "no row in the report's technique table")
        + _said_not_shown(not_shown.get(tid.upper().partition(".")[0], []))
        + rules_tagged(report, tid)
        for key in RULE_FACTS
        for tid in facts.get(key) or []
    }


def _with_functions(
    section: str,
    bundle: dict[str, Any],
    report: MalwareReport,
    technical_evidence: dict[str, list[dict[str, Any]]] | None,
    isr_reports: dict[str, Any] | None,
) -> dict[str, Any]:
    """``bundle`` with the batch functions a section that reads code is shown.

    ``function_code``: the functions whose code the section shows, each
    whole, with every entry that listed it; ``function_index``: one row for
    each function another section shows, so the section can still cite it
    (:func:`function_table`). A section that reads no
    code, and a run with no batch, gets neither key.
    """
    if section not in _CODE_SECTIONS:
        return bundle
    table = function_table(report, technical_evidence, isr_reports)
    shown = _function_code(section, table)
    listed = _function_index(section, table)
    if shown:
        bundle["function_code"] = shown
    if listed:
        bundle["function_index"] = listed
    return bundle


def _index_of(report: MalwareReport) -> dict[str, Any]:
    """The report's evidence index by entry id."""
    return {row.id: row for row in report.evidence_index}


def judge_stated(report: MalwareReport) -> tuple[str, ...]:
    """The keys of the section facts that are the judge's in this report.

    Its ratings are its own wherever they stand; the verdict, the family and the techniques
    only where it stated the verdict (``judge_decision.judge_stated_the_verdict``), and a
    family the sandbox named where the judge named none is never its own.
    """
    if not judge_stated_the_verdict(report):
        return tuple(sorted(_RATED_FACTS))
    attr = report.attribution
    named = {"family"} if attr.family and attr.family_source != "sandbox" else frozenset()
    return tuple(sorted(_RATED_FACTS | _DECIDED_FACTS | named))


def verdict_said(report: MalwareReport) -> str:
    """The verdict as a section is told it; one no confidence stands beside says so, and one
    the judge did not state why, in the words the report's head and its degradation reasons
    use."""
    from malspark.pipeline.outcome import answer_fault_clause

    if report.verdict_not_assessed:
        return f"not assessed ({report.verdict_not_assessed})"
    if report.verdict_not_given:
        return report.verdict_as_published()
    if judge_stated_the_verdict(report):
        unrated = report.overall_confidence is None
        return f"{report.verdict} (no confidence assessed)" if unrated else report.verdict
    faults = dict.fromkeys(answer_fault_clause(reason) for reason in report.degradation_reasons)
    why = "; ".join(filter(None, faults)) or "the judge assessed none, or never answered at all"
    return f"{report.verdict} (no confidence assessed: {why})"


def family_said(report: MalwareReport) -> str | None:
    """The family as a section is told it: one that is not the judge's (:func:`judge_stated`)
    with who named it, as the report's head says it (``renderers.markdown.family_qualifier``)."""
    from malspark.reporting.renderers.markdown import family_qualifier

    attr = report.attribution
    if not attr.family or "family" in judge_stated(report):
        return attr.family
    whose = "named by the judge" if attr.family_source == "judge" else family_qualifier(attr)
    return f"{attr.family} ({whose})" if whose else attr.family


def _network_value(row: Any) -> str:
    """A network row's own value: the url, the name, or the address with its port."""
    return str(getattr(row, "url", "") or getattr(row, "fqdn", "") or "") or _endpoint(row)


def _seen(rows: Iterable[Any]) -> list[str]:
    """The values of the network rows a tool recorded, not one whose row an analyst's list made."""
    return [_network_value(row) for row in rows if row.source != "analyst"]


def _has_network(net: NetworkIOCs | None) -> dict[str, bool]:
    """``has_network`` where it is known: true of a host a tool recorded, false of a report
    that holds no network value at all. Of any other, listed hosts alone, neither is stated."""
    if net and _seen([*net.domains, *net.ips]):
        return {"has_network": True}
    return {} if net and (net.domains or net.ips or net.urls) else {"has_network": False}


def _analyst_listed(report: MalwareReport, *kinds: Iterable[Any]) -> dict[str, list[str]]:
    """The rows of ``kinds`` an analyst's list made, each under one of two section facts:
    :data:`NAMED_NETWORK_FACT` where an answered entry holds the value (:func:`value_entries`)
    or the judge kept it, as the publish rule reads it (``stix_renderer.kept_kwargs``), else
    :data:`LISTED_NETWORK_FACT`. A fact without a value is left out."""
    from malspark.reporting.renderers.stix_renderer import kept_kwargs, one_reading

    rows = [row for each in kinds for row in each if row.source == "analyst"]
    if not rows:
        return {}
    holders = _network_holders(report)
    facts: dict[str, list[str]] = {}
    with one_reading(report):
        for row in rows:
            value = _network_value(row)
            named = value in holders or kept_kwargs(report, *_network_key(row))["kept_by"]
            facts.setdefault(NAMED_NETWORK_FACT if named else LISTED_NETWORK_FACT, []).append(value)
    return facts


def _network_key(row: Any) -> tuple[str, str]:
    """A network row's kind and the key its value is looked up by."""
    from malspark.reporting.ledger_projection import value_key

    kind, field_name = next(
        (kind, name)
        for kind, name in (("url", "url"), ("domain", "fqdn"), ("ip", "address"))
        if hasattr(row, name)
    )
    return kind, value_key(kind, getattr(row, field_name))


def _assessed_persistence(report: MalwareReport) -> list[str]:
    """The persistence the analysts listed, one line each, apart from the tools' mechanisms."""
    from malspark.reporting.ledger_report import analyst_persistence

    return [
        " ".join(
            part
            for part in (
                row["kind"],
                row["target"],
                f"-> {row['payload']}" if row["payload"] else "",
                f"(listed by the {row['listed_by']} analyst)" if row["listed_by"] else "",
            )
            if part
        )
        for row in analyst_persistence(report.sections)
    ]


def sandbox_watched_persistence(report: MalwareReport) -> bool:
    """Whether the sandbox was seen to give the registry and a part on files.

    Neither may be named unavailable. A report stored before the given parts
    were kept (``DynamicBehavior.given``) answers by that alone. Not where its
    answers list something that may have arranged persistence and is no row
    (``DynamicBehavior.persistence_open``).
    """
    dyn = report.dynamic
    if dyn is None:
        return False
    blind = {section_id(name) for name in dyn.unavailable}
    if blind & {"registry", "files", "file", "file_operations", "filesystem"}:
        return False
    if dyn.persistence_open:
        return False
    given = dyn.given
    return given is None or ("registry" in given and bool({"files", "dropped_files"} & set(given)))


def sandbox_recorded(report: MalwareReport) -> bool:
    """Whether a sandbox recorded the sample's behaviour: the report holds a sandbox report,
    or a network row the sandbox is the source of. What the renderers' sandbox sentences
    and the limitations inventory both read."""
    net = report.network
    return report.dynamic is not None or any(
        getattr(row, "source", None) == "sandbox"
        for row in [*(net.domains if net else []), *(net.ips if net else [])]
        + list(net.urls if net else [])
    )


def sandbox_saw_no_persistence(report: MalwareReport) -> bool:
    """The fact the Persistence section prints as "no persistence observed".

    The sandbox watched the registry and the files, and no persistence row
    was recorded.
    """
    return not report.persistence and sandbox_watched_persistence(report)


def sandbox_entry_ids(report: MalwareReport) -> list[str]:
    """The ledger ids of the sandbox answers that recorded something, in issue order.

    A sandbox answer with nothing in it — a mock with no fixture, a call that
    returned empty lists — is not an observation, so a step citing only such
    an entry has not been observed. An answer recorded something when the
    section built from it holds a value: the section builders credit an entry
    only when it added a row, and the generic block's rows are read for a
    value that is not empty.

    A network answer — the flow table, the capture — is an observation of the
    sample only when the report's network block holds a sandbox row the
    sandbox attributed to the sample's process tree: without one, what it
    recorded is the guest's traffic, and a step citing it was not observed.
    Process, file and registry answers are the sample's by what they record.
    What the sandbox extracted by itself stands in no section
    (``MalwareReport.extracted``): the entries its items were read in recorded
    something, as an item cited by its own id did.
    """
    sample_flow = _sample_tree_made_a_flow(report)
    # The pack's sandbox-status entry states what the sandbox report is, and
    # its section index how many items each section holds; neither records
    # behaviour, and neither is an observation to cite.
    rows = {
        row.id: row
        for row in report.evidence_index
        if tool_kinds.is_of(row, _SANDBOX_TOOLS) and not _states_the_report(row)
    }
    holding: set[str] = set()
    for section in report.sections:
        # A question an analyst left open is not behaviour any entry held.
        if is_open_question_section(section):
            continue
        cited = set(rows).intersection(section.evidence_ids)
        if not cited or not section_holds_something(section):
            continue
        if not sample_flow:
            cited = {eid for eid in cited if not _answers_about_the_network(rows[eid], section)}
        holding.update(cited)
    holding.update(eid for item in report.extracted for eid in item.entries if eid in rows)
    return [row.id for row in report.evidence_index if row.id in holding]


# The kinds of the sandbox entries that state what the report is or holds, not what it saw.
_REPORT_STATE_KINDS = frozenset({"sandbox_status", "sandbox_sections"})


def _states_the_report(row: Any) -> bool:
    """Whether a sandbox entry states what the report is or holds (by its kind)."""
    return tool_kinds.kind_of(row) in _REPORT_STATE_KINDS


def sandbox_item_observation(
    report: MalwareReport, items: ItemIndex | None
) -> Callable[[str], bool] | None:
    """Whether a sandbox item id a step marked observed cites is an observation, or ``None``.

    ``items`` is the run's section index. An item is one row the sandbox
    recorded, so it is an observation as the answer holding it is: a network
    item only when the sandbox attributed a flow to the sample's own tree, by
    the rule :func:`sandbox_entry_ids` applies to the network answers, unless
    the item's own row states its attribution (``sample_process_tree``), which
    then decides it. One lookup per cited id; no id list is built.
    """
    if items is None or not items.holds_items:
        return None
    sample_flow = _sample_tree_made_a_flow(report)
    read_item = getattr(items, "item", None)

    def observed(value: str) -> bool:
        text = str(value).strip().lower()
        if not items.known(text):
            return False
        # An item of a further detonation is named with it (``d2/net:3``).
        if not split_qualifier(text)[1].startswith("net:"):
            return True
        # A row that states its own attribution is read by it; else the run's rule.
        found = read_item(text) if callable(read_item) else None
        fields = found.get("fields") if isinstance(found, dict) else None
        stated = flow_row_read(fields).get(SAMPLE_TREE_KEY) if isinstance(fields, dict) else None
        return stated if isinstance(stated, bool) else sample_flow

    return observed


def raised_outside_the_tree(items: ItemIndex | None) -> Callable[[str], bool] | None:
    """Whether a cited sandbox item is a signature only processes outside the tree raised.

    As the item itself says it: every process its indicators name is outside
    (``sample_process_tree``), each one it lists names the process that acted,
    and none it leaves out names no process. An item that does not say whose
    those it leaves out are is not read as such. ``None`` where the run's index
    gives no item. One lookup per cited id.
    """
    read_item = getattr(items, "item", None)
    if items is None or not items.holds_items or not callable(read_item):
        return None

    def outside(value: str) -> bool:
        text = str(value).strip().lower()
        if not split_qualifier(text)[1].startswith("sig:"):
            return False
        found = read_item(text)
        if not isinstance(found, dict) or found.get(SAMPLE_TREE_KEY) is not False:
            return False
        if not all(isinstance(one.get(PROCESS), dict) for one in found.get("indicators") or []):
            return False
        rest = found.get("indicators_left_out")
        return not rest or ("processes" in rest and not rest.get("naming_no_process"))

    return outside


# The named sections of a sandbox report that record traffic, as the section
# built from a ``sandbox_report_section`` answer is keyed (``sandbox_<name>``).
_NETWORK_REPORT_SECTIONS = frozenset(
    {"network", "dns", "http", "https", "tcp", "udp", "tls", "hosts", "domains", "pcap"}
)


def _answers_about_the_network(row: Any, section: Any) -> bool:
    """Whether a sandbox answer records traffic: the flow table, the capture, a network section."""
    if tool_kinds.is_of(row, _NETWORK_SANDBOX_TOOLS):
        return True
    name = str(getattr(section, "key", "") or "").removeprefix("sandbox_").lower()
    if tool_kinds.is_kind(row, "sandbox_items"):
        return name == "items_network"
    # A part read by its place (``network.http``) is of the section it stands in.
    top = name.partition(".")[0]
    return tool_kinds.is_kind(row, "sandbox_report_section") and top in _NETWORK_REPORT_SECTIONS


def sample_flow_fact(report: MalwareReport) -> Any:
    """``(kind, value) -> reason``: why the sandbox shows no flow of the sample to a value.

    ``""`` when a flow to it came from the sample's process tree: an address
    the tree reached, a name that resolved to one, a URL on either. Otherwise
    the sandbox's own fact about the value, in the publish rule's words for a
    row it recorded (``stix_renderer.sandbox_row_kwargs``), or that it
    recorded no flow to it. A platform fact read from the network block,
    right or absent; what a step marked observed is asked against.
    """
    from malspark.reporting.ledger_projection import value_key
    from malspark.reporting.renderers.stix_renderer import sandbox_row_kwargs, url_host

    network = report.network
    ips = {value_key("ip", ip.address): ip for ip in (network.ips if network else [])}
    names = {
        value_key("domain", domain.fqdn): domain for domain in (network.domains if network else [])
    }
    reached = {key for key, ip in ips.items() if ip.sample_process_tree is True}

    def _address(value: str) -> str:
        key = value_key("ip", value)
        if key in reached:
            return ""
        row = ips.get(key)
        if row is not None and row.source == "sandbox":
            said = sandbox_row_kwargs(report, "ip", value).get("unattributed")
            if said:
                return str(said)
        return "the sandbox records no flow of the sample's process tree to it"

    def _name(value: str) -> str:
        row = names.get(value_key("domain", value))
        resolved = [str(a) for a in (row.resolved_ips if row is not None else [])]
        if any(value_key("ip", address) in reached for address in resolved):
            return ""
        if resolved:
            return (
                f"none of the addresses it resolved to ({', '.join(resolved)}) has a flow the "
                "sandbox attributes to the sample's process tree"
            )
        return "the sandbox records no address it resolved to that the sample's tree reached"

    def _fact(kind: str, value: str) -> str:
        text = str(value or "").strip()
        if kind == "url":
            text = url_host(text)
        text = text.strip("[]")
        if not text:
            return ""
        try:
            ipaddress.ip_address(text)
        except ValueError:
            return _name(text)
        return _address(text)

    return _fact


def _sample_tree_made_a_flow(report: MalwareReport) -> bool:
    """Whether the network block holds a sandbox row attributed to the sample's process tree."""
    network = report.network
    return network is not None and any(
        ip.source == "sandbox" and ip.sample_process_tree is True for ip in network.ips
    )


_EMPTY_VALUES = frozenset({"", "[]", "{}", "0", "none", "null", "-", "false", "no"})


def section_holds_something(section: Any) -> bool:
    """Whether an evidence section carries a value rather than an empty answer."""
    values: list[str] = []
    for row in getattr(section, "rows", None) or []:
        cells = [str(cell) for cell in row]
        # A key/value block's first cell is the field's name, not a value.
        values.extend(cells[1:] if getattr(section, "kind", "") == "kv" else cells)
    values.extend(str(item) for item in getattr(section, "items", None) or [])
    values.append(str(getattr(section, "text", "") or ""))
    return any(value.strip().lower() not in _EMPTY_VALUES for value in values)


def sandbox_started_nodes(report: MalwareReport) -> list[Any]:
    """The report's process rows the sandbox started the submitted file from, in tree order.

    Each one its row marks so, read by the one helper every surface reads the
    mark with (``sandbox_report.staged_words``); children included.
    """
    from malspark.schemas.sandbox_report import staged_words

    out: list[Any] = []
    stack = list(reversed(report.dynamic.process_tree if report.dynamic else []))
    while stack:
        node = stack.pop()
        if staged_words(node):
            out.append(node)
        stack.extend(reversed(list(node.children or [])))
    return out


# The fact a section is shown where the report marks the row the sandbox
# started the submitted file from (:func:`sandbox_start_facts`).
SANDBOX_START_FACT = "sandbox_start_path"


def sandbox_start_facts(report: MalwareReport) -> dict[str, str]:
    """Each path the sandbox started the submitted file from, with what the record shows of it.

    The one writer of the fact every writer that decides is shown (a
    section's facts, the narrative's facts block, the agreement round's
    facts): the words every surface writes beside the marked row, the rows'
    process numbers, and the sentence the process view states (``staged_note``,
    by the number of marked rows the entry speaks of, as the process view
    counts them), unchanged. A number marked in more than one task is named
    with each row's task. One entry per path in the platform's normal form
    for a path, in tree order; ``{}`` where no row is marked.
    """
    from malspark.reporting.dedupe import indicator_fingerprint
    from malspark.schemas.sandbox_report import STAGED_WORDS, staged_note

    rows: dict[tuple[str, str], list[Any]] = {}
    paths: dict[tuple[str, str], str] = {}
    for node in sandbox_started_nodes(report):
        if not node.name:
            continue
        key = indicator_fingerprint("path", str(node.name))
        paths.setdefault(key, str(node.name))
        rows.setdefault(key, []).append(node)

    def _named(nodes: list[Any]) -> str:
        tasks: dict[int, set[str]] = {}
        for node in nodes:
            tasks.setdefault(node.pid, set()).add(node.task)
        said = [
            f"{_process_named(node)} in task {node.task}"
            if node.task and len(tasks[node.pid]) > 1
            else _process_named(node)
            for node in nodes
        ]
        return ", ".join(dict.fromkeys(said))

    return {
        # Rows are counted as listed, as the process view counts them: two rows of
        # one pid may be two tasks' processes where a row carries no task.
        path: f"{STAGED_WORDS} ({_named(rows[key])}). {staged_note(len(rows[key]))}"
        for key, path in paths.items()
    }


def sandbox_start_line(report: MalwareReport) -> str:
    """:func:`sandbox_start_facts` as one line, each path a quoted value; ``""`` with none."""
    from malspark.agents.tool_fence import quoted_value

    return "; ".join(
        f"{quoted_value(path)}: {said}" for path, said in sandbox_start_facts(report).items()
    )


def sandbox_start_question(
    report: MalwareReport, entries: Any
) -> Callable[[str, Iterable[str]], str] | None:
    """``(value, cited) -> fact``: the start path's fact where a row states it from process rows.

    For a table row's value and the ids it cites: :func:`sandbox_start_facts`'
    sentence for the path, where the value is the image path or the command
    line of a row the report marks (:func:`sandbox_start_matcher`'s reading)
    and every cited entry the run holds (``entries``, an ``EntryTexts``)
    holds it only as a process row: a process view, the item reader's
    processes, or a behaviour link of a process's command line. ``""``
    otherwise: a row citing nothing, an id the run did not issue, or an entry
    that holds the value as anything else. Read by the entries' declared
    kinds and the row's value; no text is read for what it says. ``None``
    where the report marks no row.
    """
    from malspark.reporting.dedupe import indicator_fingerprint

    nodes = sandbox_started_nodes(report)
    if not nodes:
        return None
    facts = sandbox_start_facts(report)
    by_path = {indicator_fingerprint("path", path): said for path, said in facts.items()}
    by_command = {
        str(node.command_line).strip(): by_path.get(indicator_fingerprint("path", str(node.name)))
        for node in nodes
        if node.command_line and node.name
    }
    held = getattr(entries, "entries", None) or {}

    def _fact(value: str) -> str:
        text = str(value or "").strip()
        if not text:
            return ""
        return by_command.get(text) or by_path.get(indicator_fingerprint("path", text)) or ""

    def _asked(value: str, cited: Iterable[str]) -> str:
        said = _fact(value)
        ids = [found for found in map(_cited_entry, cited) if found]
        if not said or not ids:
            return ""
        for entry_id in ids:
            found = held.get(entry_id)
            # A behaviour link holds the path as its process's command line too.
            if found is None or not _holds_as_a_process_row(found, lambda t: _fact(t) == said):
                return ""
        return said

    return _asked


def _cited_entry(cited: Any) -> str:
    """The entry a citation names, in the normal form the other checks compare it in.

    Without brackets or space round it, lower case (``validation._cited_form``);
    an item citation of an entry (``ev_0012:proc:83``) is a citation of that
    entry, its item one of the entry's rows. Anything else as it is.
    """
    from malspark.analysis.sandbox_sections import is_item_id
    from malspark.pipeline.validation import _cited_form
    from malspark.schemas.evidence import ENTRY_ID_RE

    form = _cited_form(cited)
    head, sep, item = form.partition(":")
    if sep and ENTRY_ID_RE.fullmatch(head) and is_item_id(item):
        return head
    return form


# The kinds whose every answer is the report's process rows, and the item
# reader's, whose answer is one only when it was asked for its processes.
_PROCESS_ROW_KINDS = frozenset({"sandbox_processes"})
_ITEM_READER_KIND = "sandbox_items"
_BEHAVIOUR_LINK_KIND = "behaviour_code_links"


def _holds_as_a_process_row(entry: Any, same: Callable[[str], bool]) -> bool:
    """Whether an entry holds the value only as a process row, by its declared kind.

    A process view; the item reader asked for the processes section; the
    behaviour links where every link of the value (``same``: its path or its
    process's command line) was observed in process items only (their prefix,
    ``sandbox_sections.SECTION_PREFIXES``).
    """
    from malspark.analysis.sandbox_sections import SECTION_PREFIXES

    kind = tool_kinds.kind_of(entry)
    if kind in _PROCESS_ROW_KINDS:
        return True
    if kind == _ITEM_READER_KIND:
        args = entry.args if isinstance(entry.args, dict) else {}
        return str(args.get("section") or "").strip().lower() == "processes"
    if kind != _BEHAVIOUR_LINK_KIND:
        return False
    data = entry.structured if isinstance(entry.structured, dict) else {}
    process = f"{SECTION_PREFIXES['processes']}:"
    links = [
        row
        for row in data.get("links") or []
        if isinstance(row, dict) and same(str(row.get("value") or ""))
    ]
    return bool(links) and all(
        split_qualifier(str(item))[1].startswith(process)
        for row in links
        for item in row.get("items") or []
    )


def _sandbox_start(report: MalwareReport) -> dict[str, Any]:
    """The section fact :data:`SANDBOX_START_FACT`, where a row is marked; else nothing."""
    started = sandbox_start_facts(report)
    return {SANDBOX_START_FACT: started} if started else {}


def sandbox_start_matcher(report: MalwareReport) -> Callable[[str], bool] | None:
    """``value -> bool``: whether a value is the image path, or the command line, of a marked row.

    The path compared in the platform's normal form for a path
    (``dedupe.indicator_fingerprint``), the command line as written; ``None``
    where the report marks no row.
    """
    from malspark.reporting.dedupe import indicator_fingerprint

    nodes = sandbox_started_nodes(report)
    if not nodes:
        return None
    paths = {indicator_fingerprint("path", str(node.name)) for node in nodes if node.name}
    commands = {str(node.command_line).strip() for node in nodes if node.command_line}

    def _started(value: str) -> bool:
        text = str(value or "").strip()
        if not text:
            return False
        return text in commands or indicator_fingerprint("path", text) in paths

    return _started


def _process_named(node: Any) -> str:
    """A process by the number the sandbox's report gives it, in the words of every surface:
    that number is the guest's pid in some reports and the sandbox's own count in others, so
    the guest's is named apart where an answer of the run states it."""
    guest = getattr(node, "guest_pid", "")
    return f"process {node.pid}" + (f", pid {guest}" if guest else "")


def _process_lines(node: Any, depth: int) -> list[str]:
    """One line per process: its number, name and command line, children indented.

    The row the sandbox started the submitted file from carries the words
    every surface writes beside it (``sandbox_report.staged_words``), a process
    outside the sample's process tree says so, and one of a report that holds
    several tasks names its own.
    """
    from malspark.extractors.foreign_techniques import OUTSIDE_THE_TREE
    from malspark.schemas.sandbox_report import staged_words

    line = f"{'  ' * depth}{_process_named(node)} {node.name}".rstrip()
    task = getattr(node, "task", "")
    marks = [
        staged_words(node),
        OUTSIDE_THE_TREE if getattr(node, "sample_process_tree", None) is False else "",
        f"task {task}" if task else "",
    ]
    if said := "; ".join(mark for mark in marks if mark):
        line += f" ({said})"
    if node.command_line:
        line += f": {node.command_line}"
    out = [line]
    for child in node.children:
        out.extend(_process_lines(child, depth + 1))
    return out


# The tools whose answers are the sample's own strings, read or decoded, by
# their declared kinds (``CONSUMER_KINDS``).
_STRING_TOOLS = "evidence_bundles._STRING_TOOLS"

# The string-sweep kinds a responder searches a host for.
_HOST_STRING_KINDS = frozenset({"path", "registry", "mutex", "command"})


# A token of an answer's text when it is read for the values it holds: a run
# of characters none of which ends a token. One character class, no
# alternation: the scan cannot backtrack.
_TOKEN = re.compile(r"[^\s\"'`<>()\[\]{},;|]+")


def _token_forms(token: str) -> Iterator[str]:
    """The values one token of an answer names: itself, trimmed, its host, its address."""
    trimmed = token.rstrip(".:/")
    yield token
    if trimmed != token:
        yield trimmed
    if "://" in trimmed:
        try:
            host = urlsplit(trimmed).hostname
        except ValueError:
            host = None
        if host:
            yield host
    address, sep, port = trimmed.rpartition(":")
    if sep and port.isdigit() and address.count(".") == 3:
        yield address


def _value_holders(report: MalwareReport, wanted: frozenset[str]) -> dict[str, list[str]]:
    """The answered entries holding each of the ``wanted`` values.

    Read from two places, each naming the entry exactly: a captured tool
    output (its call number names its entry, held to the evidence index by
    tool, as :func:`cited_undeclared_output` holds it), and a report section
    built from one entry, or a table row that names its own entry. A section
    built from several entries whose rows name none is not read: which entry
    holds a value there is not known. Only entries the index files as
    answered count.

    Each text is scanned once, token by token, and only a token naming a
    wanted value is kept: what is held grows with the wanted values and
    their holders, never with the size of an answer, which the sample
    controls.
    """
    from malspark.schemas.evidence import entry_ids_in, format_entry_id, read_text

    index = _index_of(report)
    held: dict[str, dict[str, None]] = {}

    def add(text: str, entry_ids: Iterable[str]) -> None:
        ids = [i for i in entry_ids if (row := index.get(i)) is not None and row.ok]
        if not ids or not text:
            return
        for match in _TOKEN.finditer(text):
            for form in _token_forms(match.group(0)):
                if form in wanted:
                    held.setdefault(form, {}).update(dict.fromkeys(ids))

    for outputs in (report.technical_evidence or {}).values():
        for output in outputs:
            seq = output.get("seq")
            if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
                continue
            entry_id = format_entry_id(seq + 1)
            row = index.get(entry_id)
            tool = str(output.get("tool_name") or output.get("tool") or "")
            if row is not None and str(getattr(row, "tool", "")) == tool:
                add(read_text(output), (entry_id,))
    for section in report.sections:
        # A question an analyst left open holds no value its entry answered.
        if is_open_question_section(section):
            continue
        if len(section.evidence_ids) == 1:
            for row in section.rows:
                for cell in row:
                    add(cell, section.evidence_ids)
            for item in section.items:
                add(item, section.evidence_ids)
            add(section.text, section.evidence_ids)
            continue
        own = set(section.evidence_ids)
        for row in section.rows:
            named = sorted(set().union(*(entry_ids_in(cell) for cell in row)) & own)
            for cell in row if named else ():
                add(cell, named)
    return {form: sorted(ids) for form, ids in held.items()}


def _lookups(value: str) -> tuple[str, ...]:
    """The forms ``value`` is looked up by: itself, and an ``address:port``'s address."""
    address, sep, port = value.rpartition(":")
    if sep and (port.isdigit() or port == "None"):
        return (value, address)
    return (value,)


# The holders read per report, so the sections of one report scan its texts
# once: keyed by the report object (held weakly) and the values asked for.
# A report model is not hashable, so it is keyed by its identity, and its
# entry leaves when the report is collected.
_HOLDERS_READ: dict[int, tuple[weakref.ref[Any], dict[tuple[str, ...], dict[str, list[str]]]]] = {}


def _holders_read(report: MalwareReport) -> dict[tuple[str, ...], dict[str, list[str]]]:
    """What was read of ``report`` so far, by value list."""
    key = id(report)
    held = _HOLDERS_READ.get(key)
    if held is not None and held[0]() is report:
        return held[1]
    try:
        ref = weakref.ref(report)
    except TypeError:
        return {}
    weakref.finalize(report, _HOLDERS_READ.pop, key, None)
    _HOLDERS_READ[key] = (ref, {})
    return _HOLDERS_READ[key][1]


def _read_fingerprint(report: MalwareReport) -> int:
    """A fingerprint of everything :func:`_value_holders` reads of ``report``.

    Each index row's id and outcome, each captured output's call number, tool
    and text, and each section's entries, text, rows and items, by their
    hashes. A string caches its own hash, so after the first reading this
    costs one step per item, never a pass over the answers' text: the
    answers are scanned once per report while they stay as they were, and
    again as soon as any of them changes.
    """
    parts: list[int] = [hash(tuple((row.id, row.ok, row.tool) for row in report.evidence_index))]
    for outputs in (report.technical_evidence or {}).values():
        for output in outputs:
            parts.append(
                hash(
                    (
                        repr(output.get("seq")),
                        str(output.get("tool_name") or output.get("tool") or ""),
                        str(output.get("output") or ""),
                        str(output.get("embedded_text") or ""),
                    )
                )
            )
    for section in report.sections:
        parts.append(
            hash(
                (
                    tuple(section.evidence_ids),
                    section.text,
                    tuple(tuple(row) for row in section.rows),
                    tuple(section.items),
                )
            )
        )
    return hash(tuple(parts))


def value_entries(report: MalwareReport, values: Iterable[str]) -> dict[str, list[str]]:
    """``{<value>: [ev_0006, ev_0030]}`` for each of ``values`` an answered entry holds, in order.

    A value no entry is known to hold is left out rather than given an entry
    that may not hold it. An ``address:port`` value is looked up by its
    address too. Read once per report and value list while what is read stays
    as it was (``_HOLDERS_READ``, keyed by :func:`_read_fingerprint`).
    """
    asked = tuple(v for v in dict.fromkeys(values) if v)
    if not asked:
        return {}
    cached = _holders_read(report)
    # What was read changes the key: a report whose entries, outcomes,
    # captured outputs or sections changed since, in place or not, is read
    # again (``_read_fingerprint``).
    key = (*asked, f"\0{_read_fingerprint(report)}")
    if key in cached:
        return {value: list(ids) for value, ids in cached[key].items()}
    held = _value_holders(report, frozenset(f for v in asked for f in _lookups(v)))
    out: dict[str, list[str]] = {}
    for value in asked:
        ids = next((held[form] for form in _lookups(value) if held.get(form)), None)
        if ids:
            out[value] = list(ids)
    cached[key] = out
    return {value: list(ids) for value, ids in out.items()}


def _network_holders(report: MalwareReport) -> dict[str, list[str]]:
    """The entries holding each url, domain and ip of the report's network block."""
    net = report.network
    if net is None:
        return {}
    return value_entries(
        report,
        [
            *(u.url for u in net.urls),
            *(d.fqdn for d in net.domains),
            *(_endpoint(i) for i in net.ips),
        ],
    )


def _traffic_makers(report: MalwareReport) -> dict[str, list[str]]:
    """The urls, domains and ips of the report's network block by whose traffic each is.

    In the words the report's own table of requests gives (``request_made_by``), so a writer
    is told a request of the guest's system from the sample's. A value whose row does not say
    where it was read is left out.
    """
    from malspark.reporting.renderers.stix_renderer import (
        address_made_by,
        one_reading,
        request_made_by,
    )

    net = report.network
    out: dict[str, list[str]] = {}
    if net is None:
        return out
    with one_reading(report):
        rows: list[tuple[str, NetworkURL | NetworkDomain | NetworkIP]] = [
            *((u.url, u) for u in net.urls),
            *((d.fqdn, d) for d in net.domains),
            *((_endpoint(i), i) for i in net.ips),
        ]
        for value, row in rows:
            if row.source is None:
                continue
            if row.source != "sandbox":
                said = NO_TRAFFIC_RECORDED
            elif isinstance(row, NetworkIP):
                said = address_made_by(row)
            else:
                said = request_made_by(report, row)[1]
            out.setdefault(said, []).append(value)
    return out


def _string_entries(report: MalwareReport) -> list[str]:
    """``ev_0012 (floss)`` for every answered entry whose output is the sample's strings."""
    return [
        f"{row.id} ({row.tool})"
        for row in report.evidence_index
        if row.ok and tool_kinds.is_of(row, _STRING_TOOLS)
    ]


# The kinds whose answered entry is a crypto finding in the file itself,
# whichever server or pack step wrote it: the encryption section is shown the
# entries, so a run that measured a published constant set asks the section
# on that measurement.
_CRYPTO_FINDING_KINDS = frozenset({"crypto_constants"})


def is_crypto_finding(row: Any) -> bool:
    """Whether an evidence index row is an answered entry of a crypto-finding kind."""
    return bool(getattr(row, "ok", False)) and tool_kinds.kind_of(row) in _CRYPTO_FINDING_KINDS


def crypto_finding_entries(report: MalwareReport) -> list[str]:
    """``ev_0021 (find_crypto_constants)`` for every answered entry of a crypto-finding kind."""
    return [f"{row.id} ({row.tool})" for row in report.evidence_index if is_crypto_finding(row)]


def section_keywords(section: str) -> tuple[str, ...]:
    """The keywords that pick a section's claims (empty for a section that reads every claim)."""
    return _SECTION_CLAIM_KEYWORDS.get(section, ())


# The catalogue categories of the sandbox-called APIs each section is shown,
# beside each capability profile's count of the same category.
_SANDBOX_CALLED_CATEGORIES: dict[str, tuple[str, ...]] = {
    "encryption_scheme": ("crypto",),
    "discovery": ("discovery",),
    "evasion_antiforensics": ("anti_debug", "evasion"),
}

# The capability profile of each scope, under a key that names the scope: the
# names the import table holds (``static.api_capabilities``) and the names the
# run resolved at runtime instead (``static.api_capabilities_resolved``), and the
# names it asked the catalogue about that neither gave (``static.api_capabilities_unlisted``). A
# count under a key that names no scope reads as true of the sample whole, and
# an import-table zero then denies the names the run resolved.
IMPORT_TABLE_PROFILE_FACT = "names_in_the_import_table_by_catalogue_group"
RESOLVED_PROFILE_FACT = "names_resolved_at_runtime_not_imports_by_catalogue_group"
UNLISTED_PROFILE_FACT = "names_the_import_table_does_not_list_by_catalogue_group"


class _ImportTableCounts(dict[str, Any]):
    """A section's categories in the import table's profile, or in that of the names it
    does not list.

    :func:`is_empty` reads it one count at a time: a nonzero count opens the
    section and a profile of zeros alone does not, as when each count was a
    fact of its own.
    """


class _ResolvedNameCounts(dict[str, Any]):
    """A section's categories in the profile of the names resolved at runtime.

    :func:`is_empty` never reads it: these counts were not among a section's
    facts before they were scoped, so they open no section.
    """


_PROFILE_SCOPES: tuple[tuple[str, str, str, type[dict[str, Any]]], ...] = (
    (
        IMPORT_TABLE_PROFILE_FACT,
        "api_capabilities",
        "api_capabilities_evidence_ids",
        _ImportTableCounts,
    ),
    (
        RESOLVED_PROFILE_FACT,
        "api_capabilities_resolved",
        "api_capabilities_resolved_evidence_ids",
        _ResolvedNameCounts,
    ),
    (
        UNLISTED_PROFILE_FACT,
        "api_capabilities_unlisted",
        "api_capabilities_unlisted_evidence_ids",
        _ImportTableCounts,
    ),
)


# The capability profiles, whose line says that a group of names is no finding.
PROFILE_FACTS = frozenset({IMPORT_TABLE_PROFILE_FACT, RESOLVED_PROFILE_FACT, UNLISTED_PROFILE_FACT})
# How many names of a group a section is shown; the rest are counted.
_GROUP_NAMES = 12


def _profile_counts(static: Any, *categories: str) -> dict[str, dict[str, Any]]:
    """``{scope's key: {category: names}}`` for each capability profile the run measured, the
    count in place of the names in a report stored without them.

    A count of 0 is a finding only where something counted: a profile no
    catalogue answer filled is left out, as an absent key reads "not
    measured", rather than stated as 0. In a profile that was measured every
    category of the section is stated, a 0 included: it is true of that scope.
    """
    if static is None:
        return {}
    facts: dict[str, dict[str, Any]] = {}
    for fact, counts, evidence_ids, scoped in _PROFILE_SCOPES:
        caps = getattr(static, counts, None) or {}
        if caps or getattr(static, evidence_ids, None):
            names = (getattr(static, "api_capability_names", None) or {}).get(counts) or {}
            facts[fact] = scoped(
                {
                    category: _group_names(names.get(category), int(caps.get(category, 0)))
                    for category in categories
                }
            )
    return facts


def _group_names(names: Any, count: int) -> Any:
    """The names a count counts, or the count where the report does not hold each of them."""
    if not count or not isinstance(names, list) or len(names) != count:
        return count
    once = list(dict.fromkeys(names))
    return [*once[:_GROUP_NAMES], *_more(once, _GROUP_NAMES)]


# The section facts a parser or another tool read, or the sandbox recorded, and the counts
# over them.
READ_FACTS: frozenset[str] = frozenset(
    {
        "file_type",
        "platform",
        "language_or_compiler",
        "process_tree",
        SANDBOX_START_FACT,
        "sandbox_entries",
        "exports",
        "later_detonations",
        "declared_permissions",
        "persistence",
        "persistence_mechanisms",
        "has_network",
        "domains",
        "ips",
        "urls",
        "user_agents",
        TRAFFIC_MAKERS_FACT,
        VALUE_HOLDERS_FACT,
        "string_entries",
        "host_kind_strings",
        "obfuscation_indicators",
        "high_entropy_sections",
        "packer_matches",
        "packer_hint",
        "packer_signatures_matched",
        "static_import_count",
        "static_import_count_is_of_part",
        "strings_typed_as_indicators_count",
        IMPORT_TABLE_PROFILE_FACT,
        RESOLVED_PROFILE_FACT,
        UNLISTED_PROFILE_FACT,
        "crypto_finding_entries",
        "carved_payloads",
        "dropped_files",
        *(
            f"sandbox_called_{c}_api_count"
            for held in _SANDBOX_CALLED_CATEGORIES.values()
            for c in held
        ),
    }
)
# The facts measured in the file, each with the member of a format reading that
# holds it: the entries behind one are the readings that hold that member.
_FORMAT_FACT_MEMBERS: dict[str, tuple[str, ...]] = {
    "packer_matches": ("packer_signatures",),
    "packer_hint": ("packer_signatures",),
    "packer_signatures_matched": ("packer_signatures",),
    "high_entropy_sections": ("sections",),
    "static_import_count": ("imports", "delay_imports"),
}
# The facts that list technique ids, each id with entries of its own.
_TECHNIQUE_FACTS = frozenset(RULE_FACTS)
# The other facts of these sections that no entry is recorded for.
_UNTRACED_FACTS = frozenset({"obfuscation_indicators", "persistence_mechanisms"})


def _fact_sources(
    facts: dict[str, Any],
    report: MalwareReport,
    technical_evidence: dict[str, list[dict[str, Any]]] | None,
) -> dict[str, list[str] | dict[str, list[str]]]:
    """The entries each measured fact of a section was read from, by the fact's key.

    A fact of technique ids maps each id to its own entries. An empty list is a
    fact whose entry the report cannot name, and the section is told so. A fact
    that holds its own citations, or that says who listed it, is not in the map.
    """
    static = report.static
    sources: dict[str, list[str] | dict[str, list[str]]] = {}
    for key, value in facts.items():
        if key == IMPORT_TABLE_PROFILE_FACT:
            sources[key] = list(static.api_capabilities_evidence_ids) if static else []
        elif key == RESOLVED_PROFILE_FACT:
            sources[key] = list(static.api_capabilities_resolved_evidence_ids) if static else []
        elif key == UNLISTED_PROFILE_FACT:
            sources[key] = list(static.api_capabilities_unlisted_evidence_ids) if static else []
        elif key in _TECHNIQUE_FACTS:
            sources[key] = {
                technique: _technique_entries(technique, report, technical_evidence)
                for technique in value
            }
        elif key in _FORMAT_FACT_MEMBERS:
            sources[key] = _format_entries(
                _FORMAT_FACT_MEMBERS[key],
                report,
                technical_evidence,
                filled=key in ("packer_matches", "packer_hint"),
            )
        elif key == "strings_typed_as_indicators_count":
            rows = static.interesting_strings if static else []
            sources[key] = list(dict.fromkeys(row.entry for row in rows if row.entry))
        elif key in _UNTRACED_FACTS or key.startswith("sandbox_called_"):
            sources[key] = []
    return sources


def _format_entries(
    members: tuple[str, ...],
    report: MalwareReport,
    technical_evidence: dict[str, list[dict[str, Any]]] | None,
    *,
    filled: bool,
) -> list[str]:
    """The entries whose format reading holds one of ``members`` (``filled``: with a row in it).

    Read from the captured answers, as the projection reads the ledger's
    (``ledger_projection.static_from_ledger``), which reads these facts from
    format readings alone: the run's only one is the entry, whether or not its
    answer was captured; of several, an answer that does not read as JSON names
    nothing.
    """
    from malspark.schemas.evidence import parse_structured

    index = _index_of(report)
    readings = [
        row.id
        for row in report.evidence_index
        if row.ok and not row.repeated_of and tool_kinds.kind_of(row) == "format_info"
    ]
    if len(readings) == 1:
        return readings
    found: dict[str, None] = {}
    for outputs in (technical_evidence or {}).values():
        for output in outputs or []:
            if output.get("ok") is False or tool_kinds.kind_of(output) != "format_info":
                continue
            entry_id = _indexed_entry(output, index)
            data = parse_structured(str(output.get("output") or "")) if entry_id else None
            if not isinstance(data, dict) or data.get("error"):
                continue
            if any(
                isinstance(data.get(member), list) and (data[member] or not filled)
                for member in members
            ):
                found[entry_id] = None
    return sorted(found, key=list(index).index)


def _technique_entries(
    technique: str,
    report: MalwareReport,
    technical_evidence: dict[str, list[dict[str, Any]]] | None,
) -> list[str]:
    """The entries whose rules matched ``technique``: each hit's own, or its tool's.

    A hit that records no entry is of the answered entries of its kind and
    source; of several, only the ones whose answer holds the id are named.
    """
    index = _index_of(report)
    answers = {
        entry_id: str(output.get("output") or "")
        for outputs in (technical_evidence or {}).values()
        for output in outputs or []
        if (entry_id := _indexed_entry(output, index))
    }
    found: dict[str, None] = {}
    for hit in report.static.api_technique_hits if report.static else []:
        if str(hit.get("technique_id")) != technique:
            continue
        if hit.get("evidence_id"):
            found[str(hit["evidence_id"])] = None
            continue
        rows = [row.id for row in report.evidence_index if tool_kinds.may_have_hit(row, hit)]
        if len(rows) > 1:
            rows = [i for i in rows if technique in answers.get(i, "")]
        found.update(dict.fromkeys(rows))
    return list(found)


def _technical_facts(section: str, report: MalwareReport) -> dict[str, Any]:
    """Deterministic measurements for one technical-spine section.

    Only what the section is actually about — the shared ``binary_facts`` block
    already carries identity, and a bundle that grows past roughly a thousand
    tokens is the long-prompt regime the per-section design exists to avoid.
    """
    if section == "payloads":
        return _payload_facts(report)
    if section == "persistence_detail":
        # The tools' mechanisms and the analysts' listed rows, as two facts:
        # a run whose static block is empty still has both to state.
        return {
            "persistence_mechanisms": [p.kind for p in report.persistence],
            "persistence_assessed": _assessed_persistence(report),
            **_profile_counts(report.static, "persistence", "registry"),
        }
    if section == "configuration":
        net = report.network
        return {
            "urls": _seen(net.urls if net else []),
            "domains": _seen(net.domains if net else []),
            "user_agents": (net.user_agents if net else []),
            "string_entries": _string_entries(report),
            TRAFFIC_MAKERS_FACT: _traffic_makers(report),
            VALUE_HOLDERS_FACT: _network_holders(report),
            **(_analyst_listed(report, net.urls, net.domains) if net else {}),
            **_sandbox_start(report),
        }
    if section == "host_identifiers":
        static = report.static
        return {
            # The entries whose answers are the sample's own strings. The
            # strings themselves are in those entries and in the triage pack
            # every section leads with; the section reads them there and
            # decides what a responder should search for.
            "string_entries": _string_entries(report),
            "host_kind_strings": [
                f"{row.kind}: {row.value}"
                for row in (static.interesting_strings if static else [])
                if row.kind in _HOST_STRING_KINDS
            ],
            **_sandbox_start(report),
        }
    if section == "commands":
        # Nothing measured says what an operator can ask for; the section runs
        # only when an analyst claim or a captured tool output speaks to it.
        return {}

    # What the sandbox recorded the sample calling, by the catalogue's
    # categories (``DynamicBehavior.api_capabilities``): counted beside the
    # import profile, so a run whose imports name no crypto API but whose
    # sandbox saw one still shows the encryption section a measurement.
    called = (report.dynamic.api_capabilities if report.dynamic else None) or {}
    # Only a category the sandbox saw called is named: a section's facts are
    # what they were on every run whose sandbox called none.
    observed: dict[str, dict[str, Any]] = {
        section_key: {
            f"sandbox_called_{c}_api_count": called[c] for c in categories if called.get(c)
        }
        for section_key, categories in _SANDBOX_CALLED_CATEGORIES.items()
    }
    # The crypto findings' entries, named only where there are some: the
    # section's facts are what they were on every run that found none.
    crypto_entries = crypto_finding_entries(report) if section == "encryption_scheme" else []
    if crypto_entries:
        observed["encryption_scheme"]["crypto_finding_entries"] = crypto_entries

    static = report.static
    if static is None:
        return observed.get(section, {})

    caps = static.api_capabilities or {}
    # Distinct ids, in first-seen order. A row is a rule and two rules can
    # name one technique by two mechanisms, so a plain list handed the
    # narrative the same id twice and read as two findings.
    techniques = list(
        dict.fromkeys(
            str(h.get("technique_id"))
            for h in (static.api_technique_hits or [])
            if h.get("technique_id")
        )
    )

    if section == "packing_obfuscation":
        facts: dict[str, Any] = {
            "obfuscation_indicators": list(static.obfuscation_indicators),
            "high_entropy_sections": [
                f"{s.name} ({s.entropy:.2f})" for s in static.sections if s.entropy > 7.0
            ],
        }
        if static.packer_matches:
            facts["packer_matches"] = [_packer_line(m) for m in static.packer_matches]
        elif static.packer_hint:
            facts["packer_hint"] = static.packer_hint
        elif static.packer_checked:
            # Stated where a check answered, as the matches it found: none is no proof that
            # the file is not packed. Where none did, nothing was measured or said.
            facts["packer_signatures_matched"] = 0
        return facts

    # The counts below are the capability profile: capa's namespaces on the
    # ledger path, and on the extractor path the parked import-category table,
    # aggregated. The per-import lists that sat beside them were that table
    # read back one import at a time, and they are gone.
    if section == "encryption_scheme":
        return {**_profile_counts(static, "crypto"), **observed[section]}
    if section == "discovery":
        return {
            **_profile_counts(static, "discovery"),
            "discovery_techniques": [t for t in techniques if t in _DISCOVERY_TECHNIQUES],
            **observed[section],
        }
    if section == "evasion_antiforensics":
        return {
            **_profile_counts(static, "anti_debug", "evasion"),
            "evasion_techniques": [t for t in techniques if t in _EVASION_TECHNIQUES],
            **observed[section],
        }
    whole_profile: dict[str, Any] = {
        IMPORT_TABLE_PROFILE_FACT: dict(sorted(caps.items(), key=lambda kv: -kv[1]))
    }
    if static.api_capabilities_unlisted:
        whole_profile[UNLISTED_PROFILE_FACT] = dict(
            sorted(static.api_capabilities_unlisted.items(), key=lambda kv: -kv[1])
        )
    if section == "cli_flags":
        return whole_profile
    if section == "string_resolution":
        # The import tables' size, where a read of them answered: none read is
        # no table of size zero, and a part of one is said to be a part.
        counted: dict[str, Any] = {}
        if static.imports or static.imports_read:
            counted["static_import_count"] = len(static.imports)
            if static.imports_partial:
                counted["static_import_count_is_of_part"] = list(static.imports_partial)
        resolution: dict[str, Any] = {
            **counted,
            # The strings an indicator reading typed (url, ip, path, registry
            # key, ...), not every string the file holds; a URL given in two
            # readings is one.
            "strings_typed_as_indicators_count": sum(
                row.notes != URL_MAY_END_EARLIER for row in static.interesting_strings
            ),
            **whole_profile,
        }
        if static.api_capabilities_resolved:
            # The names the run resolved at runtime, apart from the imports:
            # the section is about how the sample finds them.
            resolution[RESOLVED_PROFILE_FACT] = dict(
                sorted(static.api_capabilities_resolved.items(), key=lambda kv: -kv[1])
            )
        return resolution
    return whole_profile


# Technique IDs the import-derived ATT&CK table can emit for these two
# subjects. Kept explicit rather than prefix-matched: T1497 is sandbox evasion
# and T1496 is resource hijacking, and a prefix rule would confuse them. A
# superset on purpose: capa emits its own ids into the same table, and a report
# stored before a rule was retired still has to bucket its rows.
_DISCOVERY_TECHNIQUES = frozenset(
    {
        "T1057",
        "T1082",
        "T1083",
        "T1087",
        "T1010",
        "T1012",
        "T1016",
        "T1049",
        "T1007",
        "T1614",
        "T1033",
    }
)
_EVASION_TECHNIQUES = frozenset(
    {
        "T1497",
        "T1497.003",
        "T1622",
        "T1620",
        "T1027",
        "T1140",
        # T1685 is what ATT&CK 19.2 made of T1562.001 and T1562.006; the two
        # retired ids stay so a report written before the move still renders.
        "T1685",
        "T1562.001",
        "T1562.006",
        "T1070.004",
        "T1070.006",
        "T1564.003",
    }
)


def _endpoint(ip: Any) -> str:
    """An address with its port, or the bare address when the run recorded no port."""
    port = getattr(ip, "port", None)
    return f"{ip.address}:{port}" if port is not None else str(ip.address)


def _carved_line(res: dict[str, Any]) -> str:
    """A carved payload as the tool stated it: a size only when the tool gave one, as the
    report's size cells read it."""
    from malspark.reporting.renderers.markdown import SIZE_NOT_RECORDED, dropped_size_cell

    size = dropped_size_cell(res)
    sized = f", {size}" if size != SIZE_NOT_RECORDED else ""
    return (
        f"{res.get('id')} ({res.get('type') or '?'}{sized}, sha256 {str(res.get('sha256') or '')})"
    )


def _packer_line(match: dict[str, Any]) -> str:
    """A packer match as the tool stated it: a confidence only when it gave one."""
    confidence = match.get("confidence")
    if not isinstance(confidence, int | float):
        return f"{match.get('name')} ({match.get('method')})"
    return f"{match.get('name')} ({float(confidence):.2f}, {match.get('method')})"


# The dropped files by the detonation and entry that list them (:func:`_dropped_by_entry`).
DROPPED_FILES_FACT = "dropped_files"
_DETONATION_RE = re.compile(r"d[1-9][0-9]{0,3}")


def _payload_facts(report: MalwareReport) -> dict[str, Any]:
    """The carved payloads and the dropped files, as the tools stated them."""
    carved = [
        _carved_line(res)
        for res in (report.static.embedded_resources if report.static else [])
        if res.get("carved")
    ]
    named = _dropped_by_entry(report)
    return {
        "carved_payloads": carved,
        DROPPED_FILES_FACT: named,
        **({PRINTED_UNDER_FACT: _FILES_PRINTED_UNDER} if carved or named else {}),
    }


def _dropped_by_entry(report: MalwareReport) -> dict[str, list[tuple[str, str]]]:
    """The dropped files by the detonation and the entry that list them: ``(name, words)``.

    Rows of one name and one content stand once, with their count; a name listed with more
    than one content says the size of each, and a file that is the submitted one says so.
    """
    from malspark.schemas.evidence import ENTRY_ID_RE

    submitted = str(report.identity.hashes.sha256 or "").lower()
    groups: dict[str, dict[tuple[str, str, str], int]] = {}
    for op in report.dynamic.file_operations if report.dynamic else []:
        if not isinstance(op, dict) or op.get("operation") != "write":
            continue
        name = str(op.get("path") or op.get("name") or "")
        if not name:
            continue
        marks = [mark for mark in op.get("observed_in") or () if isinstance(mark, dict)]
        runs = [str(mark.get("detonation") or "") for mark in marks]
        ids = [str(i) for i in op.get("evidence_ids") or ()]
        where = [run for run in runs if _DETONATION_RE.fullmatch(run)]
        where += [i for i in ids if ENTRY_ID_RE.fullmatch(i)]
        size = "" if op.get("size") is None else str(op["size"])
        row = (name, str(op.get("sha256") or "").lower(), size if size.isdecimal() else "")
        rows = groups.setdefault(", ".join(where) or "listed", {})
        rows[row] = rows.get(row, 0) + 1
    out: dict[str, list[tuple[str, str]]] = {}
    for group, rows in groups.items():
        held = Counter(name for name, _digest, _size in rows)
        out[group] = [
            (
                name,
                ", ".join(
                    said
                    for said in (
                        f"{times} times" if times > 1 else "",
                        f"{int(size):,} bytes" if size and held[name] > 1 else "",
                        "a whole copy of the submitted file"
                        if digest and digest == submitted
                        else "",
                    )
                    if said
                ),
            )
            for (name, digest, size), times in rows.items()
        ]
    return out


def is_empty(bundle: dict[str, Any]) -> bool:
    """A bundle with no claims, no tool outputs, no function code, and no meaningful facts."""
    if bundle.get("claims") or bundle.get("tool_outputs") or bundle.get("function_code"):
        return False
    facts = bundle.get("facts") or {}
    # The skip decision is the one made before the counts were scoped. A
    # section's import-table counts, and those of the names the table does not
    # list, open it only when one is nonzero; its
    # resolved-name counts never do; every other fact, a whole profile
    # included, opens it when it holds anything.
    return not any(_opens_section(v) for v in facts.values())


def _opens_section(value: Any) -> bool:
    """Whether one fact makes its section worth writing (:func:`is_empty`)."""
    if isinstance(value, _ResolvedNameCounts):
        return False
    if isinstance(value, _ImportTableCounts):
        return any(value.values())
    return bool(value)


# The facts that name where to look or who else was busy, not what the sample did.
_POINTER_FACTS = frozenset({TRAFFIC_MAKERS_FACT, VALUE_HOLDERS_FACT, PRINTED_UNDER_FACT})
_NETWORK_FACTS = frozenset({"domains", "ips", "urls", "user_agents"})
# The words of the network section that say how a program connects; "network" alone names
# the subject ("before any network step").
_CONNECTING_WORDS = (
    *(word for word in _SECTION_CLAIM_KEYWORDS["command_and_control"] if word != "network"),
    "socket",
)
# A claim's words for a connection the program makes, as its subject or as its maker. A
# sentence on whose the recorded flows were names neither.
_PROGRAM = r"(?:it|program|sample|malware|binary|payload|implant)"
_CONNECTS = (
    r"(?:connect|contact|beacon|send|post|download|upload|exfiltrate|fetch|request|communicate"
    r"|talk|open|make|reach)(?:e?s)?"
)
_MADE = r"(?:made|sent|opened|started|requested|contacted|fetched|downloaded|uploaded)"
_PROGRAM_CONNECTS_RE = re.compile(
    rf"\b{_PROGRAM}\s+(?:(?:also|then|itself|first|later|directly)\s+)?{_CONNECTS}\b"
    rf"|\b{_MADE}\s+by\s+(?:(?:the|this)\s+)?{_PROGRAM}\b(?!['’])",
    re.IGNORECASE,
)
_ASKED_RE = re.compile(r"\b(?:whether|if)\b", re.IGNORECASE)


def opens_section(
    section: str,
    bundle: dict[str, Any],
    report: MalwareReport,
    isr_reports: dict[str, Any] | None = None,
) -> bool:
    """Whether a run has something to say in a section that is written as prose.

    One of three opens it: an analyst's claim that asserts something of its
    subject or names a technique of it, a technique of its subject the run
    stands by, or something found in the file or done by the sample's own
    processes. One the run does not publish, and that every claim listing it says is
    not shown, opens none. A count, a catalogue's group of names, a rule's tag and a tool's
    answer nobody drew a claim from are shown inside an opened section and open
    none. A claim's technique is read from the answers in force
    (``isr_reports``): the bundle holds the claims the section's words picked.
    """
    from malspark.reporting.judge_decision import is_benign, standing_techniques

    benign = is_benign(report)
    published = {str(row.technique_id or "").strip().upper() for row in report.ttp_mappings}
    not_shown = _tags_not_shown(isr_reports)
    return (
        any(_claim_opens(section, claim, report) for claim in bundle.get("claims") or [])
        or any(
            _is_about(section, tid)
            for tid in standing_techniques(report)
            if tid in published or tid.partition(".")[0] not in not_shown
        )
        or (not benign and _claimed_technique_opens(section, report, isr_reports))
        or any(
            _fact_opens(key, value, report, benign)
            for key, value in (bundle.get("facts") or {}).items()
        )
    )


def _claim_opens(section: str, claim: Mapping[str, Any], report: MalwareReport) -> bool:
    """Whether a claim asserts something of the section's subject, in its own sentence.

    A statement folded into the section names no analyst: its technique placed
    it there, and under a Benign verdict that technique's own decision counts.
    A claim about the network of a benign program a sandbox watched counts where
    a flow is attributed to the program's own processes, and else by what it
    says (:func:`_says_how_it_connects`): most such claims say whose the flows were.
    """
    from malspark.analysis.coverage import asserted_clauses
    from malspark.reporting.judge_decision import is_benign

    benign = is_benign(report)
    if benign and section in _HIDING_SECTIONS:
        return False
    if not claim.get("agent"):
        return not benign
    keywords = _SECTION_CLAIM_KEYWORDS.get(section, ())
    said = [c for c in asserted_clauses(claim.get("claim") or "") if mentions(c, keywords)]
    if benign and section == "command_and_control" and _no_flow_of_its_own(report):
        return _says_how_it_connects(claim, said, report)
    return bool(said)


def _says_how_it_connects(claim: Mapping[str, Any], said: list[str], report: MalwareReport) -> bool:
    """Whether a claim's asserted clauses say how the program itself connects.

    Two do where no recorded flow is known to be the program's: a claim that cites only
    answers about its code and speaks of connecting, and one that says the program connects
    where the sandbox names no process for a flow, so that it may be the program's.
    """
    if _cites_code_alone(claim, report) and any(mentions(c, _CONNECTING_WORDS) for c in said):
        return True
    unattributed = report.network is not None and any(
        ip.source == "sandbox" and ip.sample_process_tree is None for ip in report.network.ips
    )
    return unattributed and any(_says_the_program_connects(clause) for clause in said)


def _says_the_program_connects(clause: str) -> bool:
    """Whether a clause says the program connects, and does not ask whether it does."""
    found = _PROGRAM_CONNECTS_RE.search(clause)
    return found is not None and _ASKED_RE.search(clause, 0, found.start()) is None


def _cites_code_alone(claim: Mapping[str, Any], report: MalwareReport) -> bool:
    """Whether a claim cites entries of the run and each one's answer is the file's code."""
    from malspark.schemas.evidence import ENTRY_ID_RE

    cited = {found.lower() for found in ENTRY_ID_RE.findall(_routed(claim))}
    code = {
        row.id
        for row in report.evidence_index
        if row.id in cited and tool_kinds.code_family_kind(row)
    }
    return bool(cited) and code == cited


def _no_flow_of_its_own(report: MalwareReport) -> bool:
    """Whether a sandbox watched the network and attributed no flow to the sample's processes.

    One that names its connections unavailable did not watch it.
    """
    blind = {section_id(name) for name in (report.dynamic.unavailable if report.dynamic else [])}
    if not sandbox_recorded(report) or blind & {"network", "network.tcp", "tcp"}:
        return False
    return not _sample_tree_made_a_flow(report)


def _claimed_technique_opens(
    section: str, report: MalwareReport, isr_reports: dict[str, Any] | None
) -> bool:
    """Whether a claim in force names a technique of the section's subject.

    Published or not: a check may hold a row back and the behaviour the claim
    states stands. A technique the judge dropped, under its own id or the one
    that replaced it, opens nothing.
    """
    from malspark.memory.attck_loader import revoked_by
    from malspark.reporting.claim_coverage import claims_in_force
    from malspark.reporting.judge_decision import judge_dropped

    named = {
        tid.strip().upper() for claim in claims_in_force(isr_reports) for tid in claim.technique_ids
    }
    not_shown = _tags_not_shown(isr_reports)
    named = {tid for tid in named if tid.partition(".")[0] not in not_shown}
    dropped = judge_dropped(report)
    for tid in named - dropped:
        current = revoked_by(tid) or tid
        if current not in dropped and _is_about(section, current):
            return True
    return False


def _is_about(section: str, technique_id: str) -> bool:
    """Whether a technique is of the section's subject, by its own id or by its tactic; a
    retired id is read by the one that replaced it."""
    from malspark.memory.attck_loader import revoked_by, technique_entry

    technique_id = technique_id.strip().upper()
    technique_id = revoked_by(technique_id) or technique_id
    base = technique_id.partition(".")[0]
    if base in _OWN_SECTION:
        return base in _SECTION_TECHNIQUES.get(section, frozenset())
    entry = technique_entry(technique_id)
    return entry is not None and _SAME_SUBJECT.get(section, section) in sections_about(
        entry.tactics
    )


def _fact_opens(key: str, value: Any, report: MalwareReport, benign: bool) -> bool:
    """Whether one fact is a finding in the file or an act of the sample's own processes."""
    if not value or key in _TECHNIQUE_FACTS or key in _POINTER_FACTS:
        return False
    if key != DROPPED_FILES_FACT and isinstance(value, dict | int | float):
        return False  # a count, or counts by group
    if key == DROPPED_FILES_FACT:
        return any(
            isinstance(op, dict)
            and op.get("operation") == "write"
            and op.get(SAMPLE_TREE_KEY) is not False
            for op in (report.dynamic.file_operations if report.dynamic else [])
        )
    if key in _NETWORK_FACTS and benign:
        # An address a benign program holds is a string; a connection it made is an act.
        return _sample_tree_made_a_flow(report)
    if key == "ips" and report.network is not None:
        return any(ip.sample_process_tree is not False for ip in report.network.ips)
    return True
