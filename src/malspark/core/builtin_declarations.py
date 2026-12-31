"""The declarations the built-in servers, providers and in-process tools ship with.

Data, in the schema of ``malspark.core.tool_declarations``: one block per
built-in source, holding the facts the code's name tables encode today, so
every current behaviour is the default and each consumer can move from its
table to the declaration with the same output. The comment over each block
names the tables a value comes from.

The platform's own tool servers (``services/``) hold no table of their tools
here: each declares its tools itself when it lists them, and the platform
reads that (``core.served_declarations``), kept from the last listing.

Only the declaration fields are here. A built-in server's connection settings
stay in ``config._builtin_servers``; its declaration is merged from this
module under whatever an operator stored (``tool_declarations.fill_declaration``).

The static providers' and the CAPE sidecar's workflow prompts and radare2's
error patterns live here as the text of their declarations; the adapters read
the workflow from their block, so there is one copy of each. No table of the
Ghidra or radare2 tools is shipped: each tool is read from what its server
lists, by its verb and its object (``core.program_reading``), and their
blocks say only what their tools do as a whole (``default_effects``) and
what radare2's analysis runs (``analyse_effects``).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from functools import cache
from typing import TYPE_CHECKING, Any

from malspark.core.legacy_reputation import STORED_REPUTATION_KINDS
from malspark.core.reputation import REPUTATION_KIND
from malspark.tools.errors import BAD_ARGUMENT, TOOL_FAILED

if TYPE_CHECKING:
    from malspark.core.config import MCPServerConfig
    from malspark.core.tool_declarations import SourceRef

# ---------------------------------------------------------------------------
# Model-facing text the declarations carry
# ---------------------------------------------------------------------------

# Each static provider's workflow: the tool calls, in the order the server's
# tools are best called. It is the server's declared ``prompt_fragment``, shown
# only where that server's tools are attached to the agent; the provider's own
# opening sentence and the claim guidance every static analyst is given
# (``providers.base.CLAIM_GUIDANCE``) come before it. A sentence here names only
# the server's own tools; a tool of another server is named only inside
# ``{{attached:<server>|<while that server is attached>|<otherwise>}}``, which
# the prompt resolves for the servers the request carries
# (``prompt_fragments.resolve_attached``).
# Ghidra's verification discipline, as its prompt has always worded it, with
# its own examples. The shared discipline every other static provider carries
# (``providers.base.VERIFICATION_DISCIPLINE``) holds the same rules in generic
# words; this text stays with Ghidra's declaration so a Ghidra run's prompt is
# unchanged.
GHIDRA_VERIFICATION_DISCIPLINE: str = (
    "=== VERIFICATION DISCIPLINE (suppresses confidently-wrong attribution) ===\n"
    "- A SPECIFIC claim (a named algorithm like RC4/djb2/ROR13, a constant or XOR\n"
    "  key, or a hash-resolved API) may reach CONFIDENCE >= 0.8 only if you\n"
    "  FALSIFIED it first: an emulation with a known input against the expected\n"
    "  output, OR a backward data-flow trace confirming its origin. If no such\n"
    "  check ran — the code is non-leaf or has syscall/heap side effects, or no\n"
    "  tool that runs one is attached to this request — cap CONFIDENCE at 0.7.\n"
    "- A hash-resolution result: read the FULL list of matches. If more than one\n"
    "  API name collides, do NOT blindly take the best match — disambiguate via\n"
    "  the likely source DLL, or emit CONFIDENCE <= 0.5.\n"
    "- A claim is High (>= 0.8) only with >= 2 independent evidence loci (e.g. an\n"
    "  import AND its call-site). A single locus caps at 0.7. Reconcile any\n"
    "  contradictory signals before emitting.\n"
    "- Dynamic API resolution (LoadLibrary + GetProcAddress) is by itself the\n"
    "  ORDINARY Windows idiom for optional/delay-loaded DLLs — it is NOT evidence\n"
    "  of packing or obfuscation (T1027) on its own. Only claim T1027 when you\n"
    "  observe a REAL obfuscation mechanism: a hashing/decrypt loop over API\n"
    "  names, a high-entropy/packed section, an unpacking stub, or a sparse\n"
    "  import table that hides the real APIs. A rich, fully-named import table\n"
    "  (dozens of imports across several DLLs) argues AGAINST packing. Do not\n"
    "  inflate a plain LoadLibrary/GetProcAddress pair into an obfuscation claim."
)

GHIDRA_WORKFLOW: str = (
    "=== TOOL USAGE WORKFLOW ===\n"
    "Follow this reverse engineering sequence. Prefer the malware-specific\n"
    "analyzers first — they return pre-digested triage signals in one call,\n"
    "which is far cheaper than walking every function manually:\n"
    "1. Call `load_program(file=<path>)` to load the binary into Ghidra.\n"
    "   The file path is the absolute path on the server filesystem.\n"
    "2. Call `get_current_program_info` to verify the program loaded correctly.\n"
    "3. Call `detect_malware_behaviors` for a fast behavior-category summary.\n"
    "4. Call `analyze_api_call_chains` for suspicious API sequences with threat\n"
    "   classifications.\n"
    "5. Call `find_anti_analysis_techniques` to surface packing/anti-debug/VM\n"
    "   evasion patterns.\n"
    "6. Call `extract_iocs_with_context` to pull URLs, IPs, registry keys, and\n"
    "   filesystem paths with the calling function context.\n"
    "7. Call `list_imports` to confirm suspicious API imports raised above.\n"
    "8. Call `list_strings` for any encoded/hardcoded artefacts the IOC pass\n"
    "   missed.\n"
    "9. Decompile the functions that matter for the question: `batch_decompile`\n"
    "   for several at once, `decompile_function(address=<addr>)` for one; then\n"
    "   `get_xrefs_to(address=<addr>)` to confirm call-sites.\n\n"
    "=== ADVANCED TOOLS (reach for these when the triage signals call for them) ===\n"
    "- API names resolved by hash (a hashing loop, sparse imports): call\n"
    "  `emulate_hash_batch` to brute-force the obfuscated API names.\n"
    "- Suspected encryption / ransomware: the pack's crypto constants line names the\n"
    "  published constants and where they stand; "
    "{{attached:analysis|`find_crypto_constants` on the\n"
    "  analysis server|a crypto-constant tool, where one\n"
    "  is attached,}} gives its whole answer (Ghidra's `detect_crypto_constants`\n"
    "  is not implemented).\n"
    "- Trace a key, config value, or decoded buffer through a function:\n"
    "  `analyze_dataflow(address=<addr>, direction=backward|forward)`.\n"
    "- Run a small hash / decode routine to see its output: `emulate_function`.\n"
    "- Packed binary with few functions: `find_code_gaps` to surface missed code.\n"
    "- Record `get_function_hash` on the core malicious function for attribution.\n"
    "- The falsification the verification discipline asks for is `emulate_function`\n"
    "  with a known input, or `analyze_dataflow(direction=backward)`.\n\n"
    "IMPORTANT:\n"
    "- Step 1 (load_program) MUST happen before any analysis tool call.\n"
    "- Always prefer the high-level malware analyzers (steps 3–6) before\n"
    "  decompiling individual functions — they are much cheaper.\n"
    "- Choose the functions to decompile by what the question needs; where a tool\n"
    "  is the aggregate form of another, one call of it answers many of the other.\n"
    "- Large binaries may have 1000+ functions. Prioritize entry point, main,\n"
    "  and functions referencing crypto/network/process APIs.\n"
    "- Summarize assembly patterns instead of dumping raw hex."
)

R2_WORKFLOW: str = (
    "=== TOOL USAGE WORKFLOW ===\n"
    "1. Call `open_file` with the path you are given, then `analyze` to run the\n"
    "   analysis pass.\n"
    "2. Call `list_imports` and `list_strings` to see what the binary can reach.\n"
    "3. Call `list_functions` and pick the functions that matter for the question\n"
    "   (those referencing crypto, network or process APIs first);\n"
    "   `decompile_function` those and `xrefs_to` their addresses.\n"
    "4. Summarise assembly patterns instead of dumping raw hex, and prefer one\n"
    "   summarising call over many narrow ones.\n"
)

# The CAPE MCP sidecar's workflow, the CAPE sandbox provider's dynamic
# fragment (``providers.sandbox.cape2``), sent only where its tools are attached.
CAPE_WORKFLOW: str = (
    "=== TOOL USAGE WORKFLOW ===\n"
    "Follow this sequence when given a file path or hash:\n"
    "1. Call `get_cuckoo_status` to verify the sandbox is online.\n"
    "2. Call `search_task(hash_value=<sha256>)` to check if this sample was already analyzed.\n"
    "3. If no existing task: call `submit_file(file_path=<path>)` to submit for analysis.\n"
    "4. After submission, POLL with `get_task_status(task_id=<id>)` until status "
    "is 'reported'.\n"
    "5. Once reported: call `get_task_report(task_id=<id>, format='lean')` for a "
    "summarized report.\n"
    "6. Call `get_task_iocs(task_id=<id>)` for IOCs (domains, IPs, mutexes).\n"
    "7. Optionally call `get_task_config(task_id=<id>)` for extracted malware configs.\n\n"
    "IMPORTANT: Always use format='lean' for reports to avoid context overflow. "
    "The lean format filters 50MB reports down to key findings.\n"
    "If given a Task ID directly, skip to step 5."
)

# What r2mcp is told after an answer that says no file is open, without and
# with the path radare2 can open for the job's sample.
R2_OPEN_FILE_FIRST = "call open_file with the path you are given, then call this tool again"
R2_OPEN_FILE_FIRST_AT = "call open_file with {sample_path}, then call this tool again"

# radare2's log envelope: r2mcp hands back what radare2 logged while running a
# command inside ``<log>…</log>``. An envelope and nothing else, whose lines
# are all radare2 log lines (``[LEVEL] text``, the level at the start of the
# line) with at least one ``[ERROR]`` or ``[FATAL]`` line, is radare2 saying the
# command failed with no answer beside it; the message is its lines. A line
# ends exactly where Python's ``str.splitlines`` ends one, a line holding only
# whitespace (as ``str.isspace`` has it, Unicode included) is blank, and a
# level tag in the middle of a line is part of that line's text.
_LINE_BREAK = r"\n\x0b\x0c\r\x1c-\x1e\x{85}\x{2028}\x{2029}"
_IN_LINE_SPACE = r"\t\x1f \x{a0}\x{1680}\x{2000}-\x{200a}\x{202f}\x{205f}\x{3000}"
_BREAK = rf"[{_LINE_BREAK}]"
_BLANK = rf"[{_IN_LINE_SPACE}]*"
_TEXT = rf"[^{_IN_LINE_SPACE}{_LINE_BREAK}][^{_LINE_BREAK}]*"
_LOG_LINE = rf"{_BLANK}\[[A-Z]+\]{_BLANK}{_TEXT}"
_FAILURE_LINE = rf"{_BLANK}\[(?:ERROR|FATAL)\]{_BLANK}{_TEXT}"
_ANY_LINE = rf"(?:{_LOG_LINE}|{_BLANK})"
R2_LOG_ENVELOPE = (
    rf"<log>(?P<body>(?:{_ANY_LINE}{_BREAK})*{_FAILURE_LINE}(?:{_BREAK}{_ANY_LINE})*)</log>"
)

# The ways r2mcp says "error" in place of an answer, in the order they are
# held: the open-first refusal it raises as an MCP protocol error, its log
# envelope, and the sentences it writes as an ordinary text result (without
# these the ledger filed "Invalid regex used in filter parameter, try a simpler
# expression" as a successful ``list_strings`` whose output was that sentence).
R2_ERROR_PATTERNS: tuple[dict[str, Any], ...] = (
    {
        "match": r"(?:\w+: )?Use the open_file method before calling any other method\b.*",
        "code": TOOL_FAILED,
        "applies_to": ["protocol_error"],
        "remediation": R2_OPEN_FILE_FIRST,
        "remediation_with_path": R2_OPEN_FILE_FIRST_AT,
    },
    {"match": R2_LOG_ENVELOPE, "code": TOOL_FAILED, "multiline": True, "message_group": "body"},
    {"match": r"Invalid regex used in filter parameter\b.*", "code": BAD_ARGUMENT},
    {"match": r"Invalid parameter '[^']*':.*", "code": BAD_ARGUMENT},
    {"match": r"Invalid params:.*", "code": BAD_ARGUMENT},
    {"match": r"Missing required parameter:.*", "code": BAD_ARGUMENT},
    {"match": r"Unknown tool: .*", "code": BAD_ARGUMENT},
    {"match": r"Unknown decompiler\b.*", "code": BAD_ARGUMENT},
    {
        "match": r"Cannot run (?:commands|script files) without calling the `open_file` tool.*",
        "code": TOOL_FAILED,
        "remediation": R2_OPEN_FILE_FIRST,
        "remediation_with_path": R2_OPEN_FILE_FIRST_AT,
    },
    {
        "match": r"No file is currently open\..*",
        "code": TOOL_FAILED,
        "remediation": R2_OPEN_FILE_FIRST,
        "remediation_with_path": R2_OPEN_FILE_FIRST_AT,
    },
    {
        "match": r"Failed to (?:open file|initialize r(?:adare)?2(?: core)?)\b.*",
        "code": TOOL_FAILED,
    },
    {"match": r"Error: command returned NULL", "code": TOOL_FAILED},
)

# ---------------------------------------------------------------------------
# Shared tool facts
# ---------------------------------------------------------------------------

# Where an asserting tool's answer names technique ids: under these keys within
# six levels, as ``pipeline.evidence_summary._technique_ids`` reads every source.
TECHNIQUES_ANYWHERE: tuple[dict[str, str], ...] = (
    {"path": "/**6/technique_id", "format": "attck"},
    {"path": "/**6/attck", "format": "attck"},
    {"path": "/**6/technique_ids", "format": "attck"},
    {"path": "/**6/tags", "format": "sigma_tag"},
)

_PATH = {"path": "path", "carved": "carved_path"}

# The answer shapes a reader is named by (documented in the configuration
# guide's tool declarations section). Each is a shape the paths alone cannot
# express; a shape the paths express has no reader.
READERS: dict[str, str] = {
    "pe_header": "a PE header answer: sections and the entry point, read as file layout",
    "emulated_strings_with_call_sites": (
        "rows of recovered strings, each with the call site that produced it and the "
        "routine around it, joined to the encoded blobs a static decoder read at that site"
    ),
    "function_table": "a function index: per function its start, range and what it references",
    "byte_transform": "the result of byte transforms over a range of the file, with its origin",
    "unpacked_image": "an unpacked program written out as a file of its own",
    "flow_table": "flows and DNS queries with their endpoints, from a capture or a sandbox",
    "dns_query_lines": "a text answer holding one DNS query per line",
    "packet_lines": "a text answer holding one captured packet per line, with its endpoints",
    "report_items": "sandbox report items, each with an id and the fields that place it",
    "reputation_shape": (
        "a reputation answer read by its shape: its engine tally, labels, detections, dates "
        "and report link"
    ),
}

_CAPABILITY_RULES: dict[str, Any] = {
    "kind": "capability_rules",
    "asserts_techniques": True,
    "source": "capa",
    "long_running": True,
    "rows": "/capabilities/*",
    "places": {"addresses": "/addresses"},
    "values": {"rule": "/rule", "namespace": "/namespace"},
    "function_starts": "/function_starts",
    "techniques": list(TECHNIQUES_ANYWHERE),
    "arguments": {"path": "path"},
    "display_name": "capa",
}
_SIGNATURE_RULES: dict[str, Any] = {
    "kind": "signature_rules",
    "asserts_techniques": True,
    "source": "yara",
    "rows": "/matches/*",
    "places": {"offset": "/strings/*/offset", "instance_offset": "/strings/*/instances/*/offset"},
    "values": {"rule": "/rule"},
    "techniques": list(TECHNIQUES_ANYWHERE),
    "arguments": _PATH,
    "words": ["yara", "rule", "rules"],
    "display_name": "YARA",
}


def _event_rules(argument: str) -> dict[str, Any]:
    return {
        "kind": "event_rules",
        "asserts_techniques": True,
        "source": "sigma",
        "rows": "/matches/*",
        "places": {"command_line": "/matched_fields/CommandLine"},
        "values": {"rule": "/rule", "title": "/title"},
        "techniques": list(TECHNIQUES_ANYWHERE),
        "arguments": {argument: argument},
        "words": ["sigma", "rule", "rules"],
        "display_name": "Sigma",
    }


_STRINGS: dict[str, Any] = {
    "kind": "strings",
    "rows": "/strings/*",
    "places": {"offset": "/offset"},
    "values": {"text": "/text"},
    "arguments": _PATH,
}
_EMULATED_STRINGS: dict[str, Any] = {
    "kind": "emulated_strings",
    "long_running": True,
    "rows": "/strings/*",
    "places": {"call_site": "/called_at_rva", "function": "/function_rva"},
    "values": {"text": "/string", "scheme": "/kind"},
    "arguments": _PATH,
    "reader": "emulated_strings_with_call_sites",
    "words": ["decoded", "emulation", "floss"],
    "display_name": "FLOSS",
}
_DECODED_STRINGS: dict[str, Any] = {
    "kind": "decoded_strings",
    "rows": "/results/*",
    "places": {"rva": "/rva"},
    # ``seed``: the seed a seed-and-length header stores in front of the text.
    "values": {"text": "/text", "seed": "/parameters/seed"},
    "arguments": _PATH,
}
_API_HASHES: dict[str, Any] = {
    "kind": "api_hash_resolution",
    "rows": "/hits/*",
    "places": {"rva": "/occurrences/*/rva"},
    # ``value``: the stored value itself; ``algorithm``: the hash of each reading;
    # ``set``: the set of names each reading was resolved in. Read in the whole
    # answer, not a row: ``candidates_tested``, how many values the scan tested, or
    # ``candidates_given``, how many it was given in place of a scan;
    # ``names_tried``, how many names it hashed; ``algorithms_tried``, the
    # algorithms it tried; ``matched_alone``, the rows of the values a scan matched
    # under an algorithm that matched no other (``reporting.code_constants``).
    "values": {
        "name": "/readings/*/name",
        "set": "/readings/*/set",
        "value": "/value",
        "algorithm": "/readings/*/algorithm",
        "candidates_tested": "/candidates/scanned",
        "candidates_given": "/candidates/given",
        "names_tried": "/names/names",
        "algorithms_tried": "/algorithms",
        "matched_alone": "/lone_hits/*",
    },
    "arguments": _PATH,
}


def _file(kind: str, reader: str = "") -> dict[str, Any]:
    facts: dict[str, Any] = {"kind": kind, "arguments": _PATH}
    if reader:
        facts["reader"] = reader
    return facts


_API_CATALOGUE = {"kind": "api_catalogue"}
_COMMAND_MATCH: dict[str, Any] = {
    "kind": "command_match",
    "asserts_techniques": True,
    "source": "lolbin",
    "techniques": list(TECHNIQUES_ANYWHERE),
    "arguments": {"command_lines": "command_lines"},
}
_PCAP_WORDS = ["capture", "packet", "packets", "pcap"]
_PCAP_SUMMARY: dict[str, Any] = {
    "kind": "pcap",
    "arguments": {"path": "pcap_path"},
    "reader": "flow_table",
    "words": _PCAP_WORDS,
}

# The triage pack's in-process readings that answer as a reading server's tool
# of the same name does (``pipeline.triage_pack``). Answer shapes from
# ``analysis.evidence_roots`` ``_read_entry``; capa and FLOSS long-running.
_PACK_READINGS: dict[str, dict[str, Any]] = {
    "apk_info": _file("format_info"),
    "archive_list": _file("archive_listing"),
    # capa reads the file, its code and its structure without running it (with
    # the pefile backend, file-scope features only).
    "capa": {
        **_CAPABILITY_RULES,
        "shows": (
            "the capabilities whose capa rules match features of the file, its code and its "
            "structure"
        ),
        "does_not_show": "whether the matched code runs, or a capability no rule describes",
    },
    "decode_string_blobs": _DECODED_STRINGS,
    "document_info": _file("document_info"),
    # The PE and ELF parsers' import rows cover the late-bound imports: the PE
    # delay-load table, and the one import table ELF keeps them in. The Mach-O
    # parser does not declare it: its lazily bound imports are not shown to
    # be in the rows it answers.
    "elf_info": {**_file("format_info"), "reads_delay_imports": True},
    "find_crypto_constants": _file("crypto_constants"),
    "floss": _EMULATED_STRINGS,
    "function_index": {**_file("function_index", "function_table")},
    "hashes": _file("identity"),
    "identify_file": _file("identity"),
    "iocs_from_file": _file("file_iocs"),
    "macho_info": _file("format_info"),
    "pe_info": {**_file("format_info", "pe_header"), "reads_delay_imports": True},
    "resolve_api_hashes": _API_HASHES,
    "sigma_match_sandbox": _event_rules("report"),
    "signing_info": _file("signing"),
    # Runs read as they sit in the file (``string_tools.strings``).
    "strings": {
        **_STRINGS,
        "shows": "printable ASCII and UTF-16LE runs as they sit in the file, with their offsets",
        "does_not_show": (
            "strings that are encoded, encrypted, compressed or built at run time; nor runs "
            "shorter than min_len, or past this page (read next_offset)"
        ),
    },
    "unpack_upx": _file("unpack", "unpacked_image"),
}

# The platform's sandbox report tools (``providers.sandbox_tools``). Shapes as
# ``analysis.evidence_roots`` and ``reporting.ledger_report._BUILDERS`` read
# them; the signatures assert techniques (``evidence_summary.asserting_source``).
_SANDBOX_TOOLS: dict[str, dict[str, Any]] = {
    "sandbox_report_section": {"kind": "sandbox_report_section"},
    "sandbox_processes": {
        "kind": "sandbox_processes",
        "rows": "/processes/*",
        "places": {"pid": "/pid"},
        "values": {"command_line": "/command_line", "name": "/name"},
    },
    "sandbox_network": {"kind": "sandbox_network", "reader": "flow_table"},
    "sandbox_signatures": {
        "kind": "sandbox_signatures",
        "asserts_techniques": True,
        "source": "sandbox",
        "techniques": list(TECHNIQUES_ANYWHERE),
    },
    "sandbox_dropped_files": {"kind": "sandbox_dropped_files"},
    "sandbox_registry_ops": {"kind": "sandbox_registry"},
    "sandbox_api_calls": {"kind": "sandbox_api_calls"},
    "sandbox_mutexes": {"kind": "sandbox_mutexes"},
    "sandbox_services_and_tasks": {"kind": "sandbox_services"},
    "sandbox_channels": {"kind": "sandbox_channels"},
    "sandbox_items": {"kind": "sandbox_items", "reader": "report_items"},
    # An agent's request for a further detonation
    # (``providers.detonation_requests``): it records the request and
    # detonates nothing itself; the detonation it leads to is a submission of
    # its own, recorded and disclosed as the job's first is.
    "request_detonation": {"kind": "detonation_request"},
}

# The triage pack's steps (``pipeline.triage_pack``), each recorded under the
# pack's own source. The in-process implementations answer as the sidecar's
# tools of the same name do, so they declare the same facts.
_PACK_TOOLS: dict[str, dict[str, Any]] = {
    **{
        name: _PACK_READINGS[name]
        for name in (
            "identify_file",
            "hashes",
            "signing_info",
            "pe_info",
            "elf_info",
            "macho_info",
            "apk_info",
            "document_info",
            "archive_list",
            "strings",
            "iocs_from_file",
            "capa",
            "sigma_match_sandbox",
            "floss",
            "resolve_api_hashes",
            "decode_string_blobs",
            "find_crypto_constants",
            "function_index",
            "unpack_upx",
        )
    },
    "yara_scan": _SIGNATURE_RULES,
    "api_capability": _API_CATALOGUE,
    "lolbin_lookup": _COMMAND_MATCH,
    "anti_analysis_scan": {
        "kind": "anti_analysis_scan",
        "report_sections": ["packing_obfuscation", "evasion_antiforensics"],
    },
    # The pack's scan step was recorded under this name (Ghidra's own tool's)
    # before it was renamed (``pack_steps.LEGACY_STEP_NAMES``): a stored run's
    # entries still read as the kind they were.
    "find_anti_analysis_techniques": {
        "kind": "anti_analysis_scan",
        "report_sections": ["packing_obfuscation", "evasion_antiforensics"],
    },
    "function_matches": {"kind": "function_matches"},
    # Phrases of the directed-text families (``analysis.directed_text``): one
    # row per family and normalised phrase, with where it first stands.
    "find_directed_text": {
        "kind": "directed_text",
        "rows": "/groups/*",
        "places": {"offset": "/first/offset", "place": "/first/place"},
        "values": {"text": "/phrase", "family": "/family"},
        "arguments": {"path": "path"},
    },
    # The pack's own entry for a reputation lookup that did not happen
    # (``triage_pack.REPUTATION_STEP``), which ``run_state`` shows beside a lookup.
    "reputation": {"kind": "reputation_not_asked"},
    "pcap_summary": _PCAP_SUMMARY,
    "sandbox_status": {"kind": "sandbox_status"},
    "sandbox_sections": {"kind": "sandbox_sections"},
    "behaviour_code_links": {"kind": "behaviour_code_links"},
    "sandbox_extracted": {"kind": "sandbox_extracted"},
    **{
        name: _SANDBOX_TOOLS[name]
        for name in (
            "sandbox_processes",
            "sandbox_network",
            "sandbox_signatures",
            "sandbox_dropped_files",
            "sandbox_channels",
        )
    },
}

# ---------------------------------------------------------------------------
# Which kinds each consumer's table is
# ---------------------------------------------------------------------------

# A reputation lookup about the sample: ``reputation`` (``core.reputation``),
# and the two kinds the built-in lookups declared before it, which facts
# records stored then still carry (``core.legacy_reputation``).
REPUTATION_KINDS: tuple[str, ...] = (REPUTATION_KIND, *STORED_REPUTATION_KINDS)

# The kinds that reach a service outside the deployment by what they mean,
# each with what it reaches it for. A tool of one of these kinds asks that
# service whatever server it is called through, so the run's disclosure block
# (``analysis.disclosure``) never takes a call of it, or any call through a
# local server that declares one, as staying on the machine.
OUTWARD_KINDS: dict[str, str] = {
    **{kind: "asks a reputation service about the sample" for kind in REPUTATION_KINDS},
    "indicator_report": "asks a service for its report on an indicator",
    "indicator_reputation": "asks a service for an indicator's reputation",
    "submission": "hands a service something to analyse",
    "submission_status": "asks a service how a submission is going",
}

# The kinds whose answer moves by what they mean: an identical call later in
# the same job may answer otherwise, so no agent's call of one is answered
# from an earlier entry, whatever its server's hints say
# (``tool_pinning.answers_the_job_again``). Each with why.
MOVING_KINDS: dict[str, str] = {
    "status": "says how a server or a service stands now",
    "analysis_status": "says how far an analysis has run",
    "submission": "hands a service something new to analyse with each call",
    "submission_status": "says how a submission is going, which changes as it runs",
    "sandbox_status": "says how the sandbox run stands now",
    "detonation_request": "answers by the requests and detonations the job already holds",
}

# The kinds whose answer does not read the sample's code, its text or its
# behaviour, each with what it says instead. A run that holds answers of these
# kinds alone has not examined its sample, whatever its analysts wrote
# (``pipeline.outcome.nothing_read_the_sample``). Every other kind reads the
# sample, and so does a tool that declares none and whose name gives none of the
# kinds below.
#
# Only kinds a declaration states: what the platform's shipped tools declare,
# what an operator's block does, and what a reputation server's look-ups are
# read as. A kind the platform reads off a tool's name
# (``core.program_reading.program_kind``) does not settle what the tool did:
# a name whose verb opens, checks or lists may well answer with code. Such a
# kind is in :data:`ACT_KINDS` or :data:`LAYOUT_KINDS`, or counts as reading.
UNREAD_KINDS: dict[str, str] = {
    # Which file it is, how its container is laid out, who signed it.
    "identity": "says which file it is",
    "identification": "says which format, compiler or packer the file is of",
    "signing": "says who signed the file",
    "format_info": "says how the file's header lays it out",
    "document_info": "says how the document is laid out",
    "document_indicators": "says which parts the document has",
    "archive_listing": "lists the archive's members",
    "embedded_chunks": "says where the container's chunks lie",
    "extracted_files": "lists the files the container holds",
    "resource_listing": "lists the names of the resources",
    "carve": "says where embedded files lie",
    "unpack": "writes an unpacked copy of the file",
    # The step a block names as the one that has its server analyse the program.
    "analyse_sample": "has the server analyse the program",
    # What a catalogue or a service holds.
    "reference": "says what a catalogue holds",
    "api_catalogue": "says what a catalogue holds of an API",
    "called_api_catalogue": "says what a catalogue holds of an API",
    "command_match": "says what a catalogue holds of a command line",
    **{kind: "says what a reputation service holds" for kind in REPUTATION_KINDS},
    "reputation_not_asked": "says why no reputation service was asked",
    "indicator_report": "says what a service holds of an indicator",
    "indicator_reputation": "says what a service holds of an indicator",
    # How a server or a submission stands, and what it can do.
    **{kind: says for kind, says in MOVING_KINDS.items() if kind != "status"},
    "capabilities": "says which tools the server can run",
    "sandbox_sections": "says how many items each part of a sandbox report has",
    # Hands bytes between servers.
    "sample_delivery": "hands the sample to a server",
    "reader_delivery": "hands a reading to a server",
    "artefact_delivery": "hands over an extracted file",
    "staging_release": "removes a job's staged files",
    # Works on what the call hands it.
    "text_iocs": "reads the text the call hands it",
    "calculator": "works out the expression the call hands it",
}

# The kinds a tool's name can give as well as a declaration
# (``core.declared_reading.kind_is_declared`` says which it was), each with what
# its answer says instead of the sample's code, text or behaviour. Declared,
# they read as :data:`UNREAD_KINDS` do. Read off a name they are held against
# the call and its answer (``pipeline.outcome``): a tool that answered with more
# than its kind says read the sample, whatever its name.
#
# An act on the program or its server, and how either stands: its answer is a
# statement.
ACT_KINDS: dict[str, str] = {
    "open_sample": "opens the program on its server",
    "load_sample": "opens the program on its server",
    "open_project_program": "opens the program on its server",
    "project_load": "opens the program from its server's project",
    "file_import": "takes the file into the server's project",
    "select_sample": "selects an open program",
    "sample_close": "closes the program",
    "project_navigation": "opens, saves or closes a project",
    "reanalysis": "has the server analyse the program again",
    "program_edit": "changes the server's copy of the program",
    "decompiler_choice": "chooses the server's decompiler",
    "status": "says how a server or a service stands",
}
# Those of them that open something: a call that names nothing to open did not.
OPENING_KINDS: frozenset[str] = frozenset(
    {"open_sample", "load_sample", "open_project_program", "project_load", "file_import"}
)
# How the program is laid out, as :data:`UNREAD_KINDS` has it of a header, and
# what the server holds: its answer is a list.
LAYOUT_KINDS: dict[str, str] = {
    "import_listing": "lists the names the program imports",
    "export_listing": "lists the names the program exports",
    "library_list": "lists the libraries the program links",
    "external_locations": "lists the names the program links to",
    "entrypoints": "says where the program starts",
    "segments": "says where the program's segments lie",
    "memory_maps": "says where the program is mapped",
    "address_spaces": "says which address spaces the program has",
    "current_address": "says where the server's cursor stands",
    "program_info": "says which program is open",
    "program_metadata": "says which program is open",
    "file_info": "says which file is open",
    "program_list": "lists the programs open on the server",
    "decompiler_list": "lists what the server can decompile with",
    "file_list": "lists the files the server sees",
    "server_listing": "lists what the server itself holds",
}

# The parts of an unread kind's answer that hold the sample's own text where the
# call asked for it, by name at the top of the answer. An answer that holds one,
# not empty, reads the sample; one of such a kind whose text the byte budget
# took may have held it, and counts as one that did.
SAMPLE_TEXT_PARTS_OF_KIND: dict[str, tuple[str, ...]] = {
    "format_info": ("dex_strings",),
}

# The platform's own request capability, as two core vocabularies meet in it:
# the reason an analyst gives for an open question
# (``schemas.isr_models.OpenQuestionReason``), and the declared kind of the
# platform's tool that asks for what that reason names. The kind is one that
# files on the job's request record (``providers.detonation_requests``), whose
# ceiling and requests a question can state. Read by the question an analyst
# is put about its own open questions (``agents.own_question``) through each
# held tool's declared kind, never through a name, so any tool of that kind
# on any source takes part. It routes no question: a question of the reason
# is often about the run already made, and the relation says only which held
# kind is named beside the analyst's own question.
REQUEST_KIND_BY_OPEN_QUESTION_REASON: dict[str, str] = {
    "needs_sandbox_run": "detonation_request",
}

# Each name table the core reads tools by, as the set of kinds that is exactly
# that table over every built-in tool (``tests/unit/core/
# test_every_built_in_declares_what_its_name_tables_say.py`` holds each one
# equal, tool by tool). A consumer that moves onto the declaration reads the
# kinds named here. ``legacy_names`` are names a table holds that no built-in
# tool has; a consumer keeps them for stored runs and servers declared by name.
CONSUMER_KINDS: dict[str, dict[str, Any]] = {
    "evidence_roots._WHOLE_FILE_TOOLS": {"kinds": ["identity", "signing"]},
    "evidence_roots.FILE_ASSESSMENT_TOOLS": {"kinds": [*REPUTATION_KINDS, "reputation_not_asked"]},
    "evidence_roots._REFERENCE_TOOLS": {
        "kinds": [
            "reference",
            "api_catalogue",
            "called_api_catalogue",
            "capabilities",
            "indicator_report",
        ]
    },
    "evidence_roots._IMPORT_LISTINGS": {
        "kinds": ["import_listing"],
        "legacy_names": ["get_imports"],
    },
    "evidence_roots._EXPORT_LISTINGS": {
        "kinds": ["export_listing"],
        "legacy_names": ["get_exports"],
    },
    "evidence_roots._PROGRAM_TOOLS": {
        "kinds": ["program_info"],
        "legacy_names": ["get_program_info", "program_info", "get_current_program"],
    },
    "evidence_roots._OPEN_TOOLS": {"kinds": ["load_sample", "open_project_program", "open_sample"]},
    "evidence_bundles._STRING_TOOLS": {
        "kinds": ["strings", "emulated_strings", "file_iocs", "listing_strings"]
    },
    "evidence_bundles._NETWORK_SANDBOX_TOOLS": {"kinds": ["sandbox_network", "pcap"]},
    "evidence_bundles.SANDBOX_TOOL_PREFIXES": {
        "kinds": [
            "sandbox_report_section",
            "sandbox_processes",
            "sandbox_network",
            "sandbox_signatures",
            "sandbox_dropped_files",
            "sandbox_registry",
            "sandbox_api_calls",
            "sandbox_mutexes",
            "sandbox_services",
            "sandbox_channels",
            "sandbox_items",
            "sandbox_status",
            "sandbox_sections",
            "sandbox_extracted",
            "pcap",
        ]
    },
    "ledger_report._FUNCTION_TOOLS": {
        "kinds": ["decompile", "function_disassembly"],
        "legacy_names": ["decompile", "get_function", "analyze_function", "pdf", "pdc"],
    },
    "ledger_report._FUNCTION_LIST_TOOLS": {
        "kinds": ["function_list", "method_list"],
        "legacy_names": ["get_functions", "afl"],
    },
    "validation._REFERENCE_SECTION_SOURCES": {"kinds": ["api_catalogue", "called_api_catalogue"]},
    "validation._SAMPLE_VALUE_SECTION_SOURCES": {
        "kinds": ["strings", "file_iocs", "emulated_strings"]
    },
    "validation._RULE_MATCH_SECTION_SOURCES": {
        "kinds": ["capability_rules", "signature_rules"],
        "legacy_names": ["yara"],
    },
    "markdown._ANALYSIS_TOOLS": {
        "kinds": [
            "capability_rules",
            "signature_rules",
            "command_match",
            "api_catalogue",
            "strings",
        ]
    },
    "markdown._REPUTATION_TOOLS": {
        "kinds": list(REPUTATION_KINDS),
        "legacy_names": ["file_report", "hash_lookup"],
    },
    "markdown._SANDBOX_TOOLS": {"same_as": "evidence_bundles.SANDBOX_TOOL_PREFIXES"},
    "triage_pack._REPUTATION_TOOLS": {"kinds": [*REPUTATION_KINDS, "reputation_not_asked"]},
    "triage_pack.RULE_TOOLS": {"kinds": ["capability_rules", "signature_rules"]},
    # The answers whose texts the directed-text pass reads beside the file.
    "triage_pack.directed_text_sources": {"kinds": ["emulated_strings", "decoded_strings"]},
    "run_state.reputation": {"kinds": [*REPUTATION_KINDS, "reputation_not_asked"]},
    "network_analyst._PCAP_TOOLS": {"kinds": ["packet_overview", "dns", "http"]},
    "function_map": {
        "kinds": ["api_hash_resolution", "decoded_strings", "emulated_strings", "function_index"]
    },
    "stix_renderer.recovering": {
        "kinds": ["emulated_strings", "decoded_strings", "strings", "file_iocs"]
    },
    "stix_renderer.DECODER_TOOL": {"kinds": ["decoded_strings"]},
    "call_bindings": {"kinds": ["decoded_strings", "function_index"]},
    # The answers whose stored values a drafted YARA rule matches on.
    "code_constants": {"kinds": ["decoded_strings", "api_hash_resolution"]},
    "stix_renderer._STRING_SWEEP_TOOLS": {"kinds": ["strings", "file_iocs", "text_iocs"]},
    "figures.code_listing": {"kinds": ["decompile"]},
    "ledger_projection.technique_hits": {"kinds": ["capability_rules"]},
    # The single-tool comparisons the reading half made inline.
    "evidence_summary.yara_rule_strings": {"kinds": ["signature_rules"]},
    "evidence_summary.catalogue_associations": {"kinds": ["api_catalogue"]},
}

# The platform's own kinds whose answer is an observation independent of the
# file's text: what a sandbox or a capture watched the sample do, a rule matched
# on those events, and what an emulator, a decoder or a hash resolver recovered
# from bytes that do not spell it. Their declaration states it here, for every
# entry stored before a declaration could say ``observes``; a tool of any other
# kind states it in its own declaration (``ToolFacts.observes``). A value taken
# from the file's text is confirmed by a cited entry of such a kind, or of a
# tool that declares no kind (``reporting.tool_kinds.second_source_standing``);
# every other declared kind reads the file's text again, and one source said
# twice is one source. What a sandbox extracted by itself is such a text, a
# note naming anybody's site among it: its addresses are asked for themselves
# (``reporting.extracted_record``).
OBSERVING_KINDS: frozenset[str] = frozenset(
    {
        *CONSUMER_KINDS["evidence_bundles.SANDBOX_TOOL_PREFIXES"]["kinds"],
        *CONSUMER_KINDS["network_analyst._PCAP_TOOLS"]["kinds"],
        "event_rules",
        "behaviour_code_links",
        "emulated_strings",
        "decoded_strings",
        "api_hash_resolution",
    }
) - {"sandbox_extracted"}
# The platform's own kinds that recover a value by the steps a call names (a
# transform: a cipher, a decoding, a decompression over a byte range): an
# entry that ran at least one step recovered what it answers, one that ran
# none read the file's bytes as they are.
STEPPED_KINDS: frozenset[str] = frozenset({"transform"})

# The parts of a kind's answer that are a structured record of what a sandbox
# observed, not text a tool printed (``reporting.ledger_projection``): a value
# an answer holds only there is no string sighting. Dotted paths, ``*`` for
# each element of a list. The resolved indicators of a signature, which state
# which process did what to which, wherever a view answers them: the signature
# view's (its paged call's too) and the item reader's signature items.
RECORD_PARTS_OF_KIND: dict[str, tuple[str, ...]] = {
    "sandbox_signatures": ("indicators",),
    "sandbox_items": ("items.*.indicators",),
}

# The kinds whose answer lists what a capture's conversations asked their peers
# for (TLS server names, HTTP requests), and the parts of its facts that do;
# the text the platform prints from those facts names them too. They are the
# client's own text and decide nothing of a value (``reporting.asked_names``).
# Paths as in ``RECORD_PARTS_OF_KIND``; none for a kind that answers text alone.
ASKED_PARTS_OF_KIND: dict[str, tuple[str, ...]] = {
    "pcap": ("conversations.*.asked", "conversations.*.asked_not_listed"),
    "packet_overview": (),
}

# Which section builder of ``reporting.ledger_report._BUILDERS`` each kind is
# drawn with. A kind not named here gets the generic block.
BUILDER_OF_KIND: dict[str, str] = {
    "identity": "_identity",
    "signing": "_signing",
    "format_info": "_binary_info",
    "strings": "_strings",
    "text_iocs": "_iocs",
    "file_iocs": "_iocs",
    # One reader of a rule match list, for every kind of rule table.
    "signature_rules": "_rule_table",
    "event_rules": "_rule_table",
    "capability_rules": "_rule_table",
    "sandbox_processes": "_sandbox_processes",
    "sandbox_network": "_sandbox_network",
    "sandbox_signatures": "_sandbox_signatures",
    "sandbox_dropped_files": "_sandbox_dropped",
    "sandbox_registry": "_sandbox_registry",
    "sandbox_api_calls": "_sandbox_apis",
    "sandbox_mutexes": "_sandbox_mutexes",
    "sandbox_services": "_sandbox_services",
    "sandbox_report_section": "_sandbox_section",
    "sandbox_items": "_sandbox_items",
    "sandbox_status": "_sandbox_status",
    "behaviour_code_links": "_behaviour_code",
    "sandbox_extracted": "_sandbox_extracted",
    "pcap": "_pcap",
    **{kind: "_reputation" for kind in REPUTATION_KINDS},
}

# ---------------------------------------------------------------------------
# The blocks
# ---------------------------------------------------------------------------

# What each built-in tool's call does beyond answering (``ToolFacts.effects``):
# whether it runs the sample's code, reaches a network service beyond its own
# server, and what of the sample it sends to a third party. A tool that sends
# the sample's bytes out says so by ``discloses_sample``, which the effects read
# as bytes sent (``analysis.tool_effects.sends_sample_bytes``). Every built-in
# tool declares all three, held so by
# ``tests/unit/analysis/test_each_tool_s_effects_are_declared_and_reported.py``;
# only a tool that runs whatever script or command it is given declares none,
# and says why (``why_undeclared``).
_NO_EFFECT: dict[str, Any] = {"executes": "no", "network": False, "third_party": "no"}
_EMULATES: dict[str, Any] = {**_NO_EFFECT, "executes": "emulation"}
# Reads the configured case-memory store, wherever the disclosure places it.
_READS_THE_CASE_STORE: dict[str, Any] = {**_NO_EFFECT, "network": "case_store"}
# What the sandbox service the CAPE sidecar fronts (its API, at the address the
# operator configured) is asked: its status, a search by the sample's hash, a
# task's status, report, IOCs or extracted configuration. Whether that service
# is the operator's own is not shipped: the report derives it from where the
# disclosure places the call (``analysis.tool_effects``), and says it cannot be
# told where the disclosure cannot place it.
_ASKS_THE_OPERATOR_SANDBOX: dict[str, Any] = {**_NO_EFFECT, "network": "operator_sandbox"}
# Hands the sample to that sandbox service, which runs it; the bytes going
# out are the tool's ``discloses_sample``.
_SUBMITS_TO_THE_OPERATOR_SANDBOX: dict[str, Any] = {
    "executes": "sandbox",
    "network": "operator_sandbox",
}
# radare2's analysis step (its ``sample_open.analyse_tool``,
# ``config.R2_SAMPLE_OPEN``): at level 2 and above r2mcp runs ``aaa`` (the
# provider's own account of the levels, ``providers.static.r2``), whose type
# matching (``aaft``) emulates each function with ESIL; the levels below do not.
_R2_ANALYSIS_EMULATES: dict[str, Any] = {
    "executes": "emulation",
    "when": "at analysis level 2 and above, where radare2's aaa type matching (aaft) emulates "
    "each function with ESIL",
}


def _with_effects(
    tools: Mapping[str, Mapping[str, Any]],
    effects: Mapping[str, Mapping[str, Any]],
    *,
    default: Mapping[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """``tools`` with each one's ``effects``: its own in ``effects``, else ``default``.

    Every name in ``effects`` is one of ``tools``.
    """
    missing = sorted(set(effects) - set(tools))
    if missing:
        raise KeyError(f"effects for undeclared tools: {missing}")
    out: dict[str, dict[str, Any]] = {}
    for name, facts in tools.items():
        held = effects.get(name, default)
        out[name] = {**facts, "effects": dict(held)} if held is not None else dict(facts)
    return out


def _one_program_block(role: str) -> dict[str, Any]:
    """A one-program sidecar's declaration: its role and its mount; its tools are its own."""
    return {
        "roles": [role],
        "sample_mount": "/data/samples",
        "reads_staged_sample": True,
        "trusts_served_declaration": True,
    }


# Each built-in server's declaration. ``trusts_served_declaration`` on the
# platform's own sidecars (``services/``): each declares its own tools when it
# lists them (``core.served_declarations``), and no block here holds a table of
# them; what the platform reads of them is what each server serves, kept from
# its last listing. ``roles``: ``reputation`` on the threat-intel sidecar,
# which declares a reputation lookup. ``reads_staged_sample`` on the
# three servers whose path-taking tools read the sample the platform staged
# (``agents.tool_pinning.reads_staged_sample``). ``required_env_allow`` as
# ``config.REQUIRED_ENV_ALLOW``. ``platform_owned`` on the analysis server, whose
# API hash resolution is the platform's own, as the pack's is
# (``agents.evidence_recorder._platforms_own_resolution``). A built-in server that is
# not the platform's own (VirusTotal's) ships no block here: what its catalog
# entry says of it as a whole (its role, its reference URL, how its credential
# is obtained) is in its launch entry (``config._builtin_servers``), and its
# tools are read from what it lists (``core.derived_declarations``).
_SERVER_BLOCKS: dict[str, dict[str, Any]] = {
    "analysis": {
        "trusts_served_declaration": True,
        "roles": ["rule_scanner", "strings", "decoder"],
        "required_env_allow": [
            "MALSPARK_STAGING_DIR",
            "MALSPARK_STAGING_TTL_HOURS",
            "MALSPARK_SAMPLE_ROOTS",
        ],
        "reads_staged_sample": True,
        "platform_owned": True,
    },
    "knowledge": {
        "trusts_served_declaration": True,
        "roles": ["reference"],
        "required_env_allow": [
            "MALSPARK_INDEX_RETRY_SECONDS",
            "MALSPARK_ATTCK_REFRESH_DAYS",
            "MALSPARK_SAMPLE_SHA256",
        ],
        "reads_staged_sample": True,
    },
    "network": {
        "trusts_served_declaration": True,
        "roles": ["capture"],
        "required_env_allow": ["MALSPARK_STAGING_DIR", "MALSPARK_SAMPLE_ROOTS"],
        "reads_staged_sample": True,
    },
    "threatintel": {
        "trusts_served_declaration": True,
        "roles": ["reputation"],
    },
    # The identification servers, the rule and document servers and the
    # container and Android servers: each reads the sample the worker mirrors
    # under the samples directory its container mounts read-only at
    # /data/samples (``docker/docker-compose.yml``), and none runs it.
    "die": _one_program_block("identifier"),
    "ilspy": _one_program_block("decompiler"),
    "goresym": _one_program_block("symbol_recovery"),
    "yarax": _one_program_block("rule_matcher"),
    "oletools": _one_program_block("document_reader"),
    "webcrack": _one_program_block("deobfuscator"),
    "unblob": _one_program_block("extractor"),
    "jadx": _one_program_block("decompiler"),
}

# The static providers' own blocks (``static.ghidra``, ``static.r2``) and the
# CAPE MCP sidecar's (``sandbox.cape2.mcp``). Ghidra and radare2 run on the
# operator's machine, reach no network and send nothing anywhere: their
# ``default_effects`` say so of every tool, and a tool whose definition says
# otherwise (it emulates, it runs the script or command it is given) is read
# as it says (``core.program_reading``). Ghidra's mount is the container
# path the shipped compose file mounts the samples directory at, which its
# provider's ``mirror_spec`` reads; its ``sample_open`` is
# ``config.GHIDRA_SAMPLE_OPEN``, set where it has always been set; its work
# directory is the shared default (``providers.base.DEFAULT_WORK_DIR``) and
# radare2's is ``r2-work``, which may not be hidden; its non-secret variable, which
# texts written before the variable was retired still name, is kept whole by
# the redaction of published text (``shipped_variable_names``). The
# auto-name prefixes are read with every other source's by
# ``pipeline.validation.generic_function_name``;
# Ghidra's data-label prefix is one of ``undeclared_tools.DEFAULT_DATA_LABEL_WORDS``,
# read with them as a code location (``reporting.claim_coverage``).
_PROVIDER_BLOCKS: dict[str, dict[str, Any]] = {
    "ghidra": {
        "sample_mount": "/data/samples",
        "work_dir": ".work",
        "roles": ["decompiler", "disassembler"],
        "prompt_fragment": GHIDRA_WORKFLOW,
        "variable_names": ["GHIDRA_CONTAINER_SAMPLES_PATH"],
        "auto_name_prefixes": ["FUN_", "LAB_", "SUB_"],
        "data_label_prefixes": ["DAT_"],
        "default_effects": dict(_NO_EFFECT),
    },
    "r2": {
        "work_dir": "r2-work",
        "roles": ["decompiler", "disassembler"],
        "prompt_fragment": R2_WORKFLOW,
        "error_patterns": list(R2_ERROR_PATTERNS),
        "auto_name_prefixes": ["fcn.", "loc.", "sub.", "func."],
        "default_effects": dict(_NO_EFFECT),
        "analyse_effects": dict(_R2_ANALYSIS_EMULATES),
    },
    # The workflow's ``submit_file`` sends the sample to the sandbox: declared
    # so the run's disclosure block names the upload. It names no kind on
    # purpose. The server answers a failure in one line of prose ("Error: CAPE
    # API unreachable"), and such an answer is filed as a failure only for a
    # tool that declares no kind (``schemas.evidence.build_entry``); a kind
    # would file every failed submission as an answer. A declaration with no
    # kind gives no reading, so it reads the name no other way than the
    # VirusTotal server's ``submit_file``, which the legacy reading by name
    # takes first. Each tool of its workflow declares its effects, and no kind,
    # so every other reading of them is as it was.
    "cape2_mcp": {
        "roles": ["sandbox"],
        "prompt_fragment": CAPE_WORKFLOW,
        "tool_facts": _with_effects(
            {
                "get_cuckoo_status": {},
                "get_task_config": {},
                "get_task_iocs": {},
                "get_task_report": {},
                "get_task_status": {},
                "search_task": {},
                "submit_file": {"discloses_sample": True},
            },
            {"submit_file": _SUBMITS_TO_THE_OPERATOR_SANDBOX},
            default=_ASKS_THE_OPERATOR_SANDBOX,
        ),
    },
}

# The platform's own in-process sources, declared like any server.
_IN_PROCESS_BLOCKS: dict[str, dict[str, Any]] = {
    # The pack's FLOSS step emulates the sample's code in the worker; its
    # function matches read the configured case store, which may be at an
    # address.
    "pack": {
        "label": "Triage pack",
        "platform_owned": True,
        "tool_facts": _with_effects(
            _PACK_TOOLS,
            {"floss": _EMULATES, "function_matches": _READS_THE_CASE_STORE},
            default=_NO_EFFECT,
        ),
    },
    "sandbox": {
        "label": "Sandbox report",
        "roles": ["sandbox"],
        "tool_facts": _with_effects(_SANDBOX_TOOLS, {}, default=_NO_EFFECT),
    },
    "provider:capa_yara": {
        "label": "capa and YARA",
        "roles": ["rule_scanner"],
        "tool_facts": _with_effects(
            {"capa": _CAPABILITY_RULES, "yara_scan": _SIGNATURE_RULES}, {}, default=_NO_EFFECT
        ),
    },
}


def builtin_server_names() -> tuple[str, ...]:
    """The keys of ``mcp.servers`` the platform ships: each built-in server's launch entry.

    A built-in server whose block here holds nothing (one that is not the
    platform's own) is one of them all the same.
    """
    return _builtin_names()


@cache
def _builtin_names() -> tuple[str, ...]:
    from malspark.core.config import _builtin_servers

    return tuple(dict.fromkeys((*_builtin_servers(), *_SERVER_BLOCKS)))


def server_declaration(key: str) -> dict[str, Any]:
    """The declaration fields a built-in server ships with; ``{}`` for any other key."""
    return _block(_SERVER_BLOCKS.get(key, {}))


def provider_names() -> tuple[str, ...]:
    """The provider-owned blocks that ship a declaration."""
    return tuple(_PROVIDER_BLOCKS)


def provider_declaration(provider: str) -> dict[str, Any]:
    """The declaration fields a provider-owned block ships: ghidra, r2, cape2_mcp."""
    return _block(_PROVIDER_BLOCKS.get(provider, {}))


# Where each shipped provider-owned block sits in the settings, by the source
# its declarations are read under; a provider registered at runtime adds its
# own (``core.tool_declarations.register_provider_block``).
_PROVIDER_BLOCK_PATHS: dict[str, str] = {
    "provider:ghidra": "static.ghidra",
    "provider:r2": "static.r2",
    "provider:cape2": "sandbox.cape2.mcp",
}


def provider_block_paths() -> dict[str, str]:
    """Each shipped provider-owned block's dotted settings path, by its source text."""
    return dict(_PROVIDER_BLOCK_PATHS)


@cache
def shipped_variable_names() -> frozenset[str]:
    """Every non-secret environment variable name a shipped declaration names.

    Each server and provider block says the variable names its own sentences
    name (``variable_names``); the redaction of published text keeps them
    (``pipeline.events``). Read from the shipped data alone, so the rule does
    not depend on which run's settings publish.
    """
    names: set[str] = set()
    for blocks in (_SERVER_BLOCKS, _PROVIDER_BLOCKS, _IN_PROCESS_BLOCKS):
        for block in blocks.values():
            names.update(str(name) for name in block.get("variable_names") or ())
    return frozenset(names)


def _block(block: dict[str, Any]) -> dict[str, Any]:
    """A fresh copy of one block, so no caller can change the shipped data."""
    return {key: _deep(value) for key, value in block.items()}


def _deep(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _deep(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_deep(v) for v in value]
    return value


@cache
def _in_process_validated() -> dict[str, MCPServerConfig]:
    from malspark.core.config import MCPServerConfig

    return {key: MCPServerConfig.model_validate(_block(b)) for key, b in _IN_PROCESS_BLOCKS.items()}


def in_process_declarations() -> dict[SourceRef, MCPServerConfig]:
    """The platform's in-process sources, each as a fresh block of declaration fields."""
    from malspark.core.tool_declarations import SourceRef

    return {
        SourceRef.parse(key): cfg.model_copy(deep=True)
        for key, cfg in _in_process_validated().items()
    }


def shipped_digest() -> str:
    """A short digest of every declaration this module ships, for a run's record."""
    body = {
        "servers": _SERVER_BLOCKS,
        "providers": _PROVIDER_BLOCKS,
        "in_process": _IN_PROCESS_BLOCKS,
    }
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
