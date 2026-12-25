"""Every kind the platform declares is decided once: its answer reads the sample, or it does not.

``builtin_declarations.UNREAD_KINDS`` holds the kinds whose answer does not
read the sample's code, text or behaviour. The others the platform declares
are listed here, so a kind added to a declaration is decided before it ships.
"""

from __future__ import annotations

import pytest

from malspark.core import builtin_declarations as bd
from malspark.core import declared_reading, program_reading
from malspark.core import derived_declarations as derived

READING_KINDS = frozenset(
    {
        # Its code.
        "analysis",
        "anti_analysis_scan",
        "api_hash_resolution",
        "batch_analysis",
        "behaviour_scan",
        "byte_disassembly",
        "call_chains",
        "call_graph",
        "callees",
        "callers",
        "capability_rules",
        "class_list",
        "code_gaps",
        "command",
        "crypto_constants",
        "dataflow",
        "decompile",
        "decompile_batch",
        "decompile_refresh",
        "deobfuscated_script",
        "disassembly",
        "emulation",
        "function_analysis",
        "function_count",
        "function_disassembly",
        "function_hash",
        "function_hashes",
        "function_index",
        "function_info",
        "function_list",
        "function_listing_detail",
        "function_matches",
        "function_prototype",
        "function_search",
        "function_tree",
        "macro_risk",
        "metadata_table",
        "method_list",
        "run",
        "script",
        "symbols",
        "type_list",
        "vba_macros",
        "xrefs",
        # Its text and its bytes.
        "byte_search",
        "dde_links",
        "decoded_strings",
        "directed_text",
        "embedded_objects",
        "embedded_strings",
        "emulated_strings",
        "file_iocs",
        "iocs_with_context",
        "listing",
        "listing_all_strings",
        "listing_strings",
        "memory_inspection",
        "memory_read",
        "signature_rules",
        "string_search",
        "strings",
        "transform",
        # Its behaviour.
        "behaviour_code_links",
        "dns",
        "event_rules",
        "http",
        "packet_overview",
        "pcap",
        "sandbox_api_calls",
        "sandbox_channels",
        "sandbox_dropped_files",
        "sandbox_items",
        "sandbox_mutexes",
        "sandbox_network",
        "sandbox_processes",
        "sandbox_registry",
        "sandbox_report_section",
        "sandbox_services",
        "sandbox_signatures",
    }
)


def _declared_kinds() -> set[str]:
    """Every kind a shipped declaration, a frozen one or a reading of a listed tool gives."""
    kinds = {facts.kind for facts in declared_reading.legacy_by_name().values()}
    for tools in declared_reading._own_server_facts().values():
        kinds |= {str(facts.get("kind") or "") for facts in tools.values()}
    for block in bd.in_process_declarations().values():
        kinds |= {facts.kind for facts in block.tool_facts.values()}
    for spec in bd.CONSUMER_KINDS.values():
        kinds |= set(spec.get("kinds") or ())
    kinds |= {kind for _how, _test, kind in program_reading.OBJECT_KINDS}
    kinds |= {
        value
        for name, value in vars(program_reading).items()
        if name.endswith("_KIND") and isinstance(value, str)
    }
    kinds |= {"import", "project_load", *program_reading.READ_KINDS}
    kinds |= {kind for _field, kind in derived._SAMPLE_OPEN_KINDS}
    kinds |= {derived.REPUTATION, derived.INDICATOR_REPORT}
    kinds |= {derived.SUBMISSION, derived.SUBMISSION_STATUS}
    return kinds - {""}


def test_every_declared_kind_is_decided_once() -> None:
    assert not READING_KINDS & set(bd.UNREAD_KINDS)
    assert _declared_kinds() == READING_KINDS | set(bd.UNREAD_KINDS)


def test_each_says_what_its_answer_is_instead() -> None:
    assert all(meaning.strip() for meaning in bd.UNREAD_KINDS.values())


@pytest.mark.parametrize("kinds", [bd.OUTWARD_KINDS, bd.MOVING_KINDS])
def test_what_a_service_holds_and_how_a_server_stands_read_nothing(kinds: dict[str, str]) -> None:
    assert set(kinds) <= set(bd.UNREAD_KINDS)
