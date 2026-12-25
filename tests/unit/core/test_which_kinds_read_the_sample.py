"""Every kind is decided once: its answer reads the sample, does not, or was read off a name.

``builtin_declarations.UNREAD_KINDS`` holds the kinds whose answer does not
read the sample's code, text or behaviour, and holds only kinds a declaration
states. The others are listed here, so a kind added to a declaration is decided
before it ships, and a word added to the reader of names cannot make a tool
nobody declared one that read nothing.
"""

from __future__ import annotations

from collections.abc import Iterator
from itertools import product
from typing import Any

import pytest

from malspark.core import builtin_declarations as bd
from malspark.core import declared_reading, program_reading
from malspark.core import derived_declarations as derived
from malspark.core import undeclared_tools as undeclared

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

# Kinds a name gives, which say nothing sure of the tool that carries it: what
# a verb and an object word give a program tool nobody declared, or what an
# entry stored without a source is read as by its name. Neither side holds
# them; an answer of one counts as reading the sample, as an undeclared
# tool's does.
READ_OFF_A_NAME = frozenset(
    {
        "address_spaces",
        "check",
        "current_address",
        "decompiler_choice",
        "decompiler_list",
        "documentation_completeness",
        "entrypoints",
        "export_listing",
        "external_locations",
        "file_import",
        "file_info",
        "file_list",
        "import",
        "import_listing",
        "library_list",
        "load_sample",
        "memory_maps",
        "open_project_program",
        "open_sample",
        "program_edit",
        "program_info",
        "program_list",
        "program_metadata",
        "project_load",
        "project_navigation",
        "reanalysis",
        "sample_close",
        "segments",
        "select_sample",
        # Declared by shipped tools too, and so in doubt.
        "status",
        "utility",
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
    unread = set(bd.UNREAD_KINDS)
    assert not READING_KINDS & unread
    assert not READ_OFF_A_NAME & (READING_KINDS | unread)
    assert _declared_kinds() == READING_KINDS | READ_OFF_A_NAME | unread


def test_each_says_what_its_answer_is_instead() -> None:
    assert all(meaning.strip() for meaning in bd.UNREAD_KINDS.values())


@pytest.mark.parametrize("kinds", [bd.OUTWARD_KINDS, bd.MOVING_KINDS])
def test_what_a_service_holds_and_how_a_server_stands_read_nothing(kinds: dict[str, str]) -> None:
    assert set(kinds) - READ_OFF_A_NAME <= set(bd.UNREAD_KINDS)


def _words_of_the_reader() -> tuple[set[str], set[str]]:
    """The verbs and the object words the reader of names holds, from its own tables."""
    verbs = set(undeclared._CATEGORY_BY_FIRST_WORD) | {"use", "decompilation"}
    objects = {"code", "functions", "loop", "info", "status", "decompiler"}
    for name, held in vars(program_reading).items():
        words = {w for w in held if w} if isinstance(held, frozenset) else set()
        if name.endswith("_VERBS"):
            verbs |= words or {f"{stem}e" for stem in held}
        elif name.endswith("_WORDS") or name == "_DECOMPILATION":
            objects |= words
    # What an object test asks for: the words its closure holds.
    pending: list[Any] = [test for _how, test, _kind in program_reading.OBJECT_KINDS]
    while pending:
        held = pending.pop()
        if isinstance(held, str):
            objects.add(held)
        elif isinstance(held, tuple | list | set | frozenset):
            pending.extend(held)
        elif callable(held):
            pending.extend(cell.cell_contents for cell in held.__closure__ or ())
    return verbs, objects


def _names() -> Iterator[str]:
    verbs, objects = _words_of_the_reader()
    objects |= {f"{word}s" for word in objects}
    yield from verbs | objects
    yield from (f"{verb}_{obj}" for verb, obj in product(verbs, objects))
    # An object of two words, as the tests that ask for both read it.
    pairs = {f"{a}_{b}" for a, b in product(objects, objects) if a != b}
    yield from (f"{verb}_{pair}" for verb, pair in product(("get", "check", "analyze"), pairs))


def test_the_words_the_names_are_built_of_are_the_reader_s() -> None:
    verbs, objects = _words_of_the_reader()

    assert {"get", "open", "switch", "close", "save", "dump", "validate", "eval"} <= verbs
    assert {"import", "segment", "program", "project", "completeness", "caller"} <= objects
    given = {program_reading.program_kind(name) for name in _names()}
    assert {kind for _how, _test, kind in program_reading.OBJECT_KINDS} - given <= {
        # Given by the arguments, not by the name alone.
        "function_analysis"
    }


def test_no_name_makes_a_tool_one_that_read_nothing() -> None:
    given = {
        program_reading.program_kind(name, props)
        for name, props in product(_names(), ({}, {"address": {}}))
    }

    assert not given & set(bd.UNREAD_KINDS)


@pytest.mark.parametrize("kind", sorted(READ_OFF_A_NAME))
def test_a_kind_read_off_a_name_is_not_in_the_table(kind: str) -> None:
    assert kind not in bd.UNREAD_KINDS


def test_a_part_that_holds_text_is_named_for_an_unread_kind_alone() -> None:
    assert set(bd.SAMPLE_TEXT_PARTS_OF_KIND) <= set(bd.UNREAD_KINDS)
    assert all(bd.SAMPLE_TEXT_PARTS_OF_KIND.values())
