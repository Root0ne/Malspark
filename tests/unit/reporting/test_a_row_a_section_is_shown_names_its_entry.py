"""Each row a report section is shown names the ledger entry it was read from.

A section cites entries by id, so a captured answer or a measured fact shown
without one is credited to whichever id stands near it. A row's line ends with
the entries behind it, each technique id with its own, and a row whose entry the
report cannot name says so instead of leaving the writer to pick one.
"""

from __future__ import annotations

import json
from typing import Any

from malspark.reporting.composer import LISTED_FACTS_HEADING, _bundle_text
from malspark.reporting.evidence_bundles import bundle_for, is_empty
from malspark.reporting.models import (
    EvidenceIndexRow,
    FileHashes,
    MalwareReport,
    SampleIdentity,
    StaticAnalysis,
    StringIOC,
)

_FORMAT = {"v": 1, "kind": "format_info"}
_RULES = {
    "v": 1,
    "kind": "capability_rules",
    "asserts_techniques": True,
    "techniques": [{"path": "/id"}],
    "source": "rulekit",
}
_LISTING = {"v": 1, "kind": "decompile", "reader": "listing"}
_SOURCE = "server:bench"


def _output(seq: int, tool: str, output: Any, facts: dict[str, Any], **kw: Any) -> dict[str, Any]:
    return {
        "agent_id": "static",
        "tool_name": tool,
        "args": {},
        "symbol": None,
        "output": output if isinstance(output, str) else json.dumps(output),
        "seq": seq - 1,
        "source": _SOURCE,
        "facts": facts,
        "ok": True,
        **kw,
    }


def _row(output: dict[str, Any], **kw: Any) -> EvidenceIndexRow:
    return EvidenceIndexRow(
        id=f"ev_{output['seq'] + 1:04d}",
        agent=output["agent_id"],
        tool=output["tool_name"],
        source=output["source"],
        facts=output["facts"],
        **kw,
    )


def _report(outputs: list[dict[str, Any]], **static: Any) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        static=StaticAnalysis(**static),
        evidence_index=[_row(output) for output in outputs],
        technical_evidence={"static": outputs},
    )


def _facts(section: str, report: MalwareReport) -> list[str]:
    bundle = bundle_for(section, report, report.technical_evidence)
    text = _bundle_text(section, bundle)
    found: list[str] = []
    # What a parser read, then what a matched rule tagged, each under its own heading.
    for heading in ("DETERMINISTIC FACTS:", LISTED_FACTS_HEADING):
        _, held, rest = text.partition(f"{heading}\n")
        found += rest.split("\n\n", 1)[0].splitlines() if held else []
    return found


def test_a_packer_check_names_the_reading_that_looked() -> None:
    outputs = [
        _output(3, "layout", {"sections": []}, _FORMAT),
        _output(5, "layout", {"packer_signatures": []}, _FORMAT),
    ]
    assert _facts("packing_obfuscation", _report(outputs, packer_checked=True)) == [
        "- packer_detected: False (source: ev_0005)"
    ]


def test_a_packer_is_credited_only_to_a_reading_that_found_one() -> None:
    outputs = [
        _output(3, "layout", {"packer_signatures": []}, _FORMAT),
        _output(5, "layout", {"packer_signatures": [{"name": "Pack"}]}, _FORMAT),
    ]
    (line,) = _facts("packing_obfuscation", _report(outputs, packer_hint="Pack"))
    assert line == '- packer_hint: "Pack" (source: ev_0005)'


def test_the_only_format_reading_is_the_entry_though_its_answer_was_not_captured() -> None:
    report = _report([_output(3, "layout", {}, _FORMAT)], packer_checked=True)
    report.technical_evidence = {}
    assert _facts("packing_obfuscation", report) == ["- packer_detected: False (source: ev_0003)"]


def test_a_fact_with_no_entry_says_so() -> None:
    report = _report([], packer_checked=True, obfuscation_indicators=["xor loop"])
    assert _facts("packing_obfuscation", report) == [
        '- obfuscation_indicators: ["xor loop"] (source entry not named)',
        "- packer_detected: False (source entry not named)",
    ]


def test_each_technique_names_its_own_entries_and_not_the_profile_s() -> None:
    outputs = [_output(8, "rules", {"rules": [{"id": "T1027"}]}, _RULES)]
    report = _report(
        outputs,
        api_capabilities={"evasion": 1},
        api_capabilities_evidence_ids=["ev_0040"],
        api_technique_hits=[
            {"technique_id": "T1027", "source": "rulekit", "kind": "capability_rules"},
            {"technique_id": "T1622", "source": "names", "evidence_id": "ev_0040"},
            {"technique_id": "T1140", "source": "elsewhere", "kind": "capability_rules"},
        ],
    )
    profile, techniques = _facts("evasion_antiforensics", report)
    assert profile.endswith(" (source: ev_0040)")
    assert techniques == (
        '- evasion_techniques: ["T1027", "T1622", "T1140"] '
        "(source: T1027: ev_0008; T1622: ev_0040; T1140: source entry not named)"
    )


def test_of_several_rule_answers_only_the_ones_holding_the_id_are_named() -> None:
    outputs = [
        _output(8, "rules", {"rules": [{"id": "T1027"}]}, _RULES),
        _output(9, "rules", {"rules": [{"id": "T1140"}]}, _RULES),
    ]
    hit = {"technique_id": "T1140", "source": "rulekit", "kind": "capability_rules"}
    (line,) = _facts("evasion_antiforensics", _report(outputs, api_technique_hits=[hit]))
    assert line == '- evasion_techniques: ["T1140"] (source: T1140: ev_0009)'


def test_the_counts_of_the_string_section_name_their_readings() -> None:
    outputs = [_output(3, "layout", {"imports": []}, _FORMAT)]
    strings = [StringIOC(value="C:\\a\\b", kind="path", entry="ev_0006")]
    lines = _facts(
        "string_resolution", _report(outputs, imports_read=True, interesting_strings=strings)
    )
    assert lines[:2] == [
        "- static_import_count: 0 (source: ev_0003)",
        "- strings_typed_as_indicators_count: 1 (source: ev_0006)",
    ]


def test_a_captured_answer_is_shown_with_its_entry() -> None:
    listing = "int f(void)\n{\n  return 0;\n}\n"
    known = _output(7, "lift", listing, _LISTING, symbol="0x1400")
    # An answer the index names under another tool is no entry of that id.
    other = _output(9, "lift", listing, _LISTING, symbol="0x1500")
    report = _report([known, other])
    report.evidence_index[1].tool = "another"
    text = _bundle_text("commands", bundle_for("commands", report, report.technical_evidence))
    assert '- "lift" ["0x1400"] (source: ev_0007):' in text
    assert '- "lift" ["0x1500"] (source entry not named):' in text


def test_a_repeat_is_shown_with_the_entry_that_holds_its_answer() -> None:
    listing = "int f(void)\n{\n  return 0;\n}\n"
    outputs = [
        _output(7, "lift", listing, _LISTING, symbol="0x1400"),
        _output(9, "lift", "the same call as ev_0007", _LISTING, symbol="0x1400"),
    ]
    report = _report(outputs)
    report.evidence_index[1].repeated_of = "ev_0007"
    items = bundle_for("commands", report, report.technical_evidence)["tool_outputs"]
    assert [item["entry"] for item in items] == ["ev_0007", "ev_0007"]


def test_naming_a_source_opens_no_section() -> None:
    assert is_empty(bundle_for("evasion_antiforensics", _report([])))
